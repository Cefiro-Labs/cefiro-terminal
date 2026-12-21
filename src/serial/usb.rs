//! Serial devices as IOKit describes them: the call-out path of each
//! `IOSerialBSDClient` and, for USB adapters, the USB device above it in the
//! IOService plane (vendor and product names and IDs, serial number and
//! location ID). The USB identity follows a device that macOS names
//! differently after being plugged into another port, and tells a different
//! adapter that appears at the same path from the one a tab was using.

use serde::{Deserialize, Serialize};

/// What identifies a USB serial adapter across unplugging and plugging it
/// back: vendor and product IDs plus its serial number or, for adapters
/// without one, the port it is plugged into (`locationID`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbIdentity {
    pub vendor_id: u16,
    pub product_id: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_id: Option<u32>,
    /// Which of the adapter's USB interfaces the port is: tells the ports of
    /// an adapter with several apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<u8>,
}

impl UsbIdentity {
    /// The same physical adapter: same IDs, and the same serial number when
    /// both have one (it may have moved to another port), otherwise the same
    /// port.
    pub fn matches(&self, other: &UsbIdentity) -> bool {
        if (self.vendor_id, self.product_id) != (other.vendor_id, other.product_id) {
            return false;
        }
        match (&self.serial, &other.serial) {
            (Some(a), Some(b)) => a == b,
            _ => self.location_id.is_some() && self.location_id == other.location_id,
        }
    }

    /// Whether the port at `there`, on this same adapter, is the one that was
    /// at `here`, rather than another port of the adapter.
    fn same_port(&self, here: &str, other: &UsbIdentity, there: &str) -> bool {
        match (self.interface, other.interface) {
            (Some(a), Some(b)) => a == b,
            // A port named after the serial number keeps its name wherever
            // the adapter is plugged in: with another one, it is another port.
            _ => !(self.serial.as_ref()).is_some_and(|s| here.contains(s.as_str()) && there.contains(s.as_str())),
        }
    }

    /// `0403:6001`.
    pub fn ids(&self) -> String {
        format!("{:04x}:{:04x}", self.vendor_id, self.product_id)
    }
}

/// The USB device a serial port belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsbInfo {
    pub vendor_id: u16,
    pub product_id: u16,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    pub location_id: Option<u32>,
    /// The USB interface of the device the port is on.
    pub interface: Option<u8>,
}

impl UsbInfo {
    pub fn identity(&self) -> UsbIdentity {
        UsbIdentity {
            vendor_id: self.vendor_id,
            product_id: self.product_id,
            serial: self.serial.clone(),
            location_id: self.location_id,
            interface: self.interface,
        }
    }
}

/// A serial port present right now.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SerialDevice {
    /// Call-out device (`/dev/cu.…`), the one to open.
    pub path: String,
    /// `IOTTYBaseName` and `IOTTYSuffix` (`usbserial-A50285BI`).
    pub name: String,
    pub usb: Option<UsbInfo>,
}

impl SerialDevice {
    /// What to call the port: the USB product name, or the TTY name.
    pub fn label(&self) -> String {
        self.usb
            .as_ref()
            .and_then(|u| u.product.clone())
            .filter(|p| !p.trim().is_empty())
            .unwrap_or_else(|| self.path.trim_start_matches("/dev/").to_string())
    }

    /// "FT232R USB UART · FTDI · 0403:6001 · serial A50285BI · location 0x14100000";
    /// just the TTY name for ports that are not USB.
    pub fn description(&self) -> String {
        let Some(u) = &self.usb else {
            return self.name.clone();
        };
        let mut parts = Vec::new();
        parts.extend(u.product.clone().filter(|s| !s.trim().is_empty()));
        parts.extend(u.vendor.clone().filter(|s| !s.trim().is_empty()));
        parts.push(u.identity().ids());
        if let Some(s) = &u.serial {
            parts.push(tr!("serial {}", s));
        }
        if let Some(l) = u.location_id {
            parts.push(tr!("location {}", format!("0x{l:08x}")));
        }
        parts.join(" · ")
    }

    pub fn identity(&self) -> Option<UsbIdentity> {
        self.usb.as_ref().map(UsbInfo::identity)
    }
}

/// Ports that are no use to open from a terminal.
fn hidden(path: &str) -> bool {
    path.contains("Bluetooth-Incoming") || path == "/dev/cu.debug-console"
}

/// Serial ports present right now, sorted by path, with their USB details
/// when IOKit has them. Falls back to the `/dev/cu.*` names when the
/// registry can't be read.
pub fn devices() -> Vec<SerialDevice> {
    let mut v = registry::serial_ports().unwrap_or_else(|| {
        crate::profiles::serial_devices()
            .into_iter()
            .map(|path| SerialDevice {
                name: path.trim_start_matches("/dev/cu.").to_string(),
                path,
                usb: None,
            })
            .collect()
    });
    v.retain(|d| !hidden(&d.path));
    v.sort_by(|a, b| a.path.cmp(&b.path));
    v
}

/// Where a port is now, as [`locate`] finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Located {
    /// At the expected path, and it is the expected adapter (or the adapter
    /// can't be told apart).
    Here,
    /// The expected adapter is at another path now.
    Moved(SerialDevice),
    /// The path holds another adapter, and the expected one is not present.
    Different(SerialDevice),
    /// Neither the path nor the adapter is present.
    Missing,
}

/// Find `path` or, when `want` is known, the adapter it identifies among
/// `devices` (as [`devices`] lists them). Paths outside IOKit, such as a
/// pseudo-terminal, only count by whether the file exists (`exists`).
pub fn locate(path: &str, want: Option<&UsbIdentity>, devices: &[SerialDevice], exists: bool) -> Located {
    let at_path = devices.iter().find(|d| d.path == path);
    let Some(want) = want else {
        return if exists || at_path.is_some() {
            Located::Here
        } else {
            Located::Missing
        };
    };
    let adapter_here = at_path.and_then(SerialDevice::identity).filter(|id| want.matches(id));
    if let Some(id) = &adapter_here
        && (want.interface.is_none() || id.interface.is_none() || want.interface == id.interface)
    {
        return Located::Here;
    }
    let mut same = devices.iter().filter(|d| {
        d.path != path
            && d.identity()
                .is_some_and(|id| want.matches(&id) && want.same_port(path, &id, &d.path))
    });
    if let (Some(d), None) = (same.next(), same.next()) {
        return Located::Moved(d.clone());
    }
    if adapter_here.is_some() {
        return Located::Here;
    }
    match at_path {
        Some(d) if d.usb.is_some() => Located::Different(d.clone()),
        // Not a USB adapter (or no details): nothing to compare.
        Some(_) => Located::Here,
        None if exists => Located::Here,
        None => Located::Missing,
    }
}

/// The identity a profile keeps for `typed`: the one the editor already held
/// for that path (`held`, belonging to `held_path`), else that of the
/// adapter at `typed` now. A path typed by hand forgets an identity picked
/// for another path.
pub fn identity_to_save(
    typed: &str,
    devices: &[SerialDevice],
    held: Option<&UsbIdentity>,
    held_path: &str,
) -> Option<UsbIdentity> {
    let present = || {
        devices
            .iter()
            .find(|d| d.path == typed)
            .and_then(SerialDevice::identity)
    };
    if typed == held_path {
        held.cloned().or_else(present)
    } else {
        present()
    }
}

/// Hand-written IOKit bindings: only what listing serial ports needs.
#[cfg(target_os = "macos")]
mod registry {
    use super::{SerialDevice, UsbInfo};
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFString;
    use std::ffi::{CStr, c_char, c_void};

    type IoObject = u32;
    type KernReturn = i32;

    const IO_SERVICE_PLANE: &CStr = c"IOService";
    /// How far up from a serial port its USB device may be (port, driver,
    /// interface, composite device, device…).
    const MAX_DEPTH: usize = 16;

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOServiceMatching(name: *const c_char) -> *mut c_void;
        fn IOServiceGetMatchingServices(main_port: u32, matching: *mut c_void, existing: *mut IoObject) -> KernReturn;
        fn IOIteratorNext(iterator: IoObject) -> IoObject;
        fn IOObjectRelease(object: IoObject) -> KernReturn;
        fn IOObjectConformsTo(object: IoObject, class_name: *const c_char) -> u32;
        fn IORegistryEntryCreateCFProperty(
            entry: IoObject,
            key: *const c_void,
            allocator: *const c_void,
            options: u32,
        ) -> *const c_void;
        fn IORegistryEntryGetParentEntry(entry: IoObject, plane: *const c_char, parent: *mut IoObject) -> KernReturn;
    }

    /// An IOKit object released on drop.
    pub(super) struct Object(pub(super) IoObject);
    impl Drop for Object {
        fn drop(&mut self) {
            // SAFETY: we own one reference to a valid object.
            unsafe { IOObjectRelease(self.0) };
        }
    }

    /// Every registered service of class `class`.
    pub(super) fn services(class: &CStr) -> Option<Vec<Object>> {
        // SAFETY: the matching dictionary is consumed by
        // IOServiceGetMatchingServices; the iterator is released by `Object`.
        unsafe {
            let matching = IOServiceMatching(class.as_ptr());
            if matching.is_null() {
                return None;
            }
            let mut it: IoObject = 0;
            if IOServiceGetMatchingServices(0, matching, &mut it) != 0 {
                return None;
            }
            let it = Object(it);
            let mut out = Vec::new();
            loop {
                let o = IOIteratorNext(it.0);
                if o == 0 {
                    break;
                }
                out.push(Object(o));
            }
            Some(out)
        }
    }

    fn property(entry: &Object, key: &str) -> Option<CFType> {
        let key = CFString::new(key);
        // SAFETY: valid entry and key; the result follows the create rule.
        unsafe {
            let v = IORegistryEntryCreateCFProperty(entry.0, key.as_concrete_TypeRef().cast(), std::ptr::null(), 0);
            (!v.is_null()).then(|| CFType::wrap_under_create_rule(v))
        }
    }

    pub(super) fn string(entry: &Object, keys: &[&str]) -> Option<String> {
        keys.iter()
            .find_map(|k| property(entry, k).and_then(|v| v.downcast_into::<CFString>()))
            .map(|s| s.to_string())
            .filter(|s| !s.trim().is_empty())
    }

    pub(super) fn number(entry: &Object, key: &str) -> Option<i64> {
        property(entry, key)
            .and_then(|v| v.downcast_into::<CFNumber>())
            .and_then(|n| n.to_i64())
    }

    fn conforms(entry: &Object, class: &CStr) -> bool {
        // SAFETY: valid entry and class name.
        unsafe { IOObjectConformsTo(entry.0, class.as_ptr()) != 0 }
    }

    pub(super) fn parent(entry: &Object) -> Option<Object> {
        let mut p: IoObject = 0;
        // SAFETY: valid entry; on success we own one reference to the parent.
        (unsafe { IORegistryEntryGetParentEntry(entry.0, IO_SERVICE_PLANE.as_ptr(), &mut p) } == 0 && p != 0)
            .then_some(Object(p))
    }

    /// The details of a USB device entry (`IOUSBHostDevice`).
    pub(super) fn usb_info(dev: &Object) -> Option<UsbInfo> {
        let vendor_id = u16::try_from(number(dev, "idVendor")?).ok()?;
        let product_id = u16::try_from(number(dev, "idProduct")?).ok()?;
        Some(UsbInfo {
            vendor_id,
            product_id,
            vendor: string(dev, &["USB Vendor Name", "kUSBVendorString"]),
            product: string(dev, &["USB Product Name", "kUSBProductString"]),
            serial: string(dev, &["USB Serial Number", "kUSBSerialNumberString"]),
            location_id: number(dev, "locationID").and_then(|l| u32::try_from(l).ok()),
            interface: None,
        })
    }

    /// The USB device `entry` hangs from, if any.
    pub(super) fn usb_ancestor(entry: &Object) -> Option<UsbInfo> {
        let mut cur = parent(entry)?;
        let mut interface = None;
        for _ in 0..MAX_DEPTH {
            if conforms(&cur, c"IOUSBHostDevice") || conforms(&cur, c"IOUSBDevice") {
                return usb_info(&cur).map(|info| UsbInfo { interface, ..info });
            }
            if interface.is_none() {
                interface = number(&cur, "bInterfaceNumber").and_then(|n| u8::try_from(n).ok());
            }
            cur = parent(&cur)?;
        }
        None
    }

    pub(super) fn serial_ports() -> Option<Vec<SerialDevice>> {
        let ports = services(c"IOSerialBSDClient")?;
        Some(
            ports
                .iter()
                .filter_map(|p| {
                    let path = string(p, &["IOCalloutDevice"])?;
                    let name = format!(
                        "{}{}",
                        string(p, &["IOTTYBaseName"]).unwrap_or_default(),
                        string(p, &["IOTTYSuffix"]).unwrap_or_default()
                    );
                    Some(SerialDevice {
                        path,
                        name,
                        usb: usb_ancestor(p),
                    })
                })
                .collect(),
        )
    }
}

#[cfg(not(target_os = "macos"))]
mod registry {
    pub(super) fn serial_ports() -> Option<Vec<super::SerialDevice>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usb(vid: u16, pid: u16, serial: Option<&str>, loc: Option<u32>) -> UsbInfo {
        UsbInfo {
            vendor_id: vid,
            product_id: pid,
            vendor: Some("FTDI".into()),
            product: Some("FT232R USB UART".into()),
            serial: serial.map(String::from),
            location_id: loc,
            interface: None,
        }
    }

    fn dev(path: &str, usb: Option<UsbInfo>) -> SerialDevice {
        SerialDevice {
            path: path.into(),
            name: path.trim_start_matches("/dev/cu.").into(),
            usb,
        }
    }

    #[test]
    fn identity_prefers_the_serial_number_then_the_port() {
        let a = usb(0x0403, 0x6001, Some("A5"), Some(0x1410_0000)).identity();
        // Same adapter in another port.
        assert!(a.matches(&usb(0x0403, 0x6001, Some("A5"), Some(0x1420_0000)).identity()));
        // Another adapter of the same model in the same port.
        assert!(!a.matches(&usb(0x0403, 0x6001, Some("B7"), Some(0x1410_0000)).identity()));
        assert!(!a.matches(&usb(0x1a86, 0x7523, Some("A5"), Some(0x1410_0000)).identity()));
        // Without a serial number, only the port tells them apart.
        let b = usb(0x1a86, 0x7523, None, Some(0x1410_0000)).identity();
        assert!(b.matches(&usb(0x1a86, 0x7523, None, Some(0x1410_0000)).identity()));
        assert!(!b.matches(&usb(0x1a86, 0x7523, None, Some(0x1420_0000)).identity()));
        let c = usb(0x1a86, 0x7523, None, None).identity();
        assert!(!c.matches(&c), "nothing to tell two of them apart");
    }

    #[test]
    fn locate_follows_the_adapter() {
        let a = usb(0x2341, 0x0043, Some("75830"), Some(0x1410_0000));
        let want = a.identity();
        let here = [dev("/dev/cu.usbmodem14101", Some(a.clone()))];
        assert_eq!(locate("/dev/cu.usbmodem14101", Some(&want), &here, true), Located::Here);
        // Plugged into another port: macOS names it after the new location.
        let moved = SerialDevice {
            path: "/dev/cu.usbmodem14201".into(),
            ..here[0].clone()
        };
        assert_eq!(
            locate(
                "/dev/cu.usbmodem14101",
                Some(&want),
                std::slice::from_ref(&moved),
                false
            ),
            Located::Moved(moved.clone())
        );
        // Another board at the old path, and ours is gone.
        let other = dev(
            "/dev/cu.usbmodem14101",
            Some(usb(0x2341, 0x0043, Some("99999"), Some(0x1410_0000))),
        );
        assert_eq!(
            locate("/dev/cu.usbmodem14101", Some(&want), std::slice::from_ref(&other), true),
            Located::Different(other.clone())
        );
        // Ours elsewhere wins over a stranger at the path.
        assert_eq!(
            locate(
                "/dev/cu.usbmodem14101",
                Some(&want),
                &[other.clone(), moved.clone()],
                true
            ),
            Located::Moved(moved)
        );
        assert_eq!(
            locate("/dev/cu.usbmodem14101", Some(&want), &[], false),
            Located::Missing
        );
        // Two identical matches elsewhere: don't guess.
        let twin = |p: &str| dev(p, Some(usb(0x1a86, 0x7523, Some("X"), None)));
        let want = twin("").identity().unwrap();
        assert_eq!(
            locate("/dev/cu.a", Some(&want), &[twin("/dev/cu.b"), twin("/dev/cu.c")], false),
            Located::Missing
        );
    }

    /// The ports of one adapter share its identity: while they come back one
    /// by one, the first isn't taken for the one that is missing.
    #[test]
    fn locate_tells_the_ports_of_an_adapter_apart() {
        let port = |path: &str, interface| {
            let mut info = usb(0x0403, 0x6010, Some("FT12"), Some(0x1410_0000));
            info.interface = interface;
            dev(path, Some(info))
        };
        let (a, b) = (port("/dev/cu.usbmodem1", Some(0)), port("/dev/cu.usbmodem3", Some(2)));
        let want = a.identity().unwrap();
        assert_eq!(
            locate(&a.path, Some(&want), std::slice::from_ref(&b), false),
            Located::Missing
        );
        // Both back under other names: ours is the one on the same interface.
        let (a2, b2) = (port("/dev/cu.usbmodem5", Some(0)), port("/dev/cu.usbmodem7", Some(2)));
        assert_eq!(
            locate(&a.path, Some(&want), &[b2.clone(), a2.clone()], false),
            Located::Moved(a2.clone())
        );
        // The names swapped.
        let (a3, b3) = (port(&b.path, Some(0)), port(&a.path, Some(2)));
        assert_eq!(
            locate(&a.path, Some(&want), &[a3.clone(), b3], true),
            Located::Moved(a3)
        );
        // An identity saved without the interface goes by the name.
        let (x, y) = (
            port("/dev/cu.usbserial-FT120", Some(0)),
            port("/dev/cu.usbserial-FT121", Some(1)),
        );
        let old = UsbIdentity {
            interface: None,
            ..x.identity().unwrap()
        };
        assert_eq!(
            locate(&x.path, Some(&old), std::slice::from_ref(&y), false),
            Located::Missing
        );
        assert_eq!(locate(&x.path, Some(&old), &[x.clone(), y], true), Located::Here);
    }

    #[test]
    fn locate_without_identity_goes_by_the_path() {
        let pty = [dev("/dev/cu.debug", None)];
        assert_eq!(locate("/dev/ttys009", None, &pty, true), Located::Here);
        assert_eq!(locate("/dev/ttys009", None, &pty, false), Located::Missing);
        // A known identity and a path IOKit doesn't describe (a symlink, a pty).
        let want = usb(1, 2, Some("s"), None).identity();
        assert_eq!(locate("/tmp/port", Some(&want), &pty, true), Located::Here);
        assert_eq!(locate("/tmp/port", Some(&want), &pty, false), Located::Missing);
    }

    #[test]
    fn the_saved_identity_follows_the_typed_path() {
        let a = usb(0x0403, 0x6001, Some("A5"), None);
        let b = usb(0x0403, 0x6001, Some("B7"), None);
        let devs = [dev("/dev/cu.a", Some(a.clone())), dev("/dev/cu.b", Some(b.clone()))];
        // Unchanged path keeps what was saved, even with another adapter there now.
        assert_eq!(
            identity_to_save("/dev/cu.a", &devs, Some(&b.identity()), "/dev/cu.a"),
            Some(b.identity())
        );
        // Nothing saved yet: learn it from the adapter at the path.
        assert_eq!(
            identity_to_save("/dev/cu.a", &devs, None, "/dev/cu.a"),
            Some(a.identity())
        );
        // A path typed by hand takes that adapter's identity, or none.
        assert_eq!(
            identity_to_save("/dev/cu.b", &devs, Some(&a.identity()), "/dev/cu.a"),
            Some(b.identity())
        );
        assert_eq!(
            identity_to_save("/dev/cu.gone", &devs, Some(&a.identity()), "/dev/cu.a"),
            None
        );
        // Unplugged while editing: the saved identity stays.
        assert_eq!(
            identity_to_save("/dev/cu.a", &[], Some(&a.identity()), "/dev/cu.a"),
            Some(a.identity())
        );
    }

    #[test]
    fn names_for_people() {
        let d = dev(
            "/dev/cu.usbserial-A5",
            Some(usb(0x0403, 0x6001, Some("A5"), Some(0x1410_0000))),
        );
        assert_eq!(d.label(), "FT232R USB UART");
        assert_eq!(
            d.description(),
            "FT232R USB UART · FTDI · 0403:6001 · serial A5 · location 0x14100000"
        );
        let bt = dev("/dev/cu.SoundcoreSpaceA40", None);
        assert_eq!(bt.label(), "cu.SoundcoreSpaceA40");
        assert_eq!(bt.description(), "SoundcoreSpaceA40");
    }

    #[test]
    fn identities_load_from_old_and_new_profiles() {
        let id: UsbIdentity = toml::from_str("vendor_id = 1027\nproduct_id = 24577\n").unwrap();
        assert_eq!((id.serial.clone(), id.location_id), (None, None));
        let text = toml::to_string(&id).unwrap();
        assert!(!text.contains("serial") && !text.contains("location"), "{text}");
    }

    /// The registry lists the same call-out devices as `/dev`, with USB
    /// details read from real IOKit entries. Opens no device.
    #[cfg(target_os = "macos")]
    #[test]
    fn registry_matches_dev() {
        let mut from_dev = crate::profiles::serial_devices();
        from_dev.sort();
        let listed: Vec<String> = devices().into_iter().map(|d| d.path).collect();
        assert_eq!(listed, from_dev);
        for d in devices() {
            assert!(d.path.starts_with("/dev/cu."), "{d:?}");
            assert!(!d.name.is_empty(), "{d:?}");
        }
    }

    /// The property reader and the walk up the IOService plane, on whatever
    /// USB devices this Mac has (hubs, cables…): every interface finds the
    /// device it belongs to, with the same IDs.
    #[cfg(target_os = "macos")]
    #[test]
    fn usb_details_from_the_registry() {
        let devices = registry::services(c"IOUSBHostDevice").unwrap();
        for d in &devices {
            let info = registry::usb_info(d).expect("idVendor and idProduct");
            assert!(info.vendor_id != 0 || info.product_id != 0, "{info:?}");
        }
        let interfaces = registry::services(c"IOUSBHostInterface").unwrap();
        for i in &interfaces {
            let Some(vid) = registry::number(i, "idVendor") else {
                continue;
            };
            let found = registry::usb_ancestor(i).expect("the interface's device");
            assert_eq!(i64::from(found.vendor_id), vid);
        }
        println!("{} USB devices, {} interfaces", devices.len(), interfaces.len());
    }
}
