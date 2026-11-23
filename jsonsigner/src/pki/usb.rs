use serde::Serialize;
#[cfg(target_os = "linux")]
use std::{fs, path::Path};

#[cfg(target_os = "linux")]
const SUPPORTED_VENDOR_IDS: &[&str] = &["096e", "2ccf"];
#[cfg(target_os = "linux")]
const SUPPORTED_PRODUCT_IDS: &[&str] = &["0807", "080a", "080f"];

#[derive(Debug, Clone, Serialize)]
pub struct UsbDongle {
    pub sysfs_name: String,
    pub vendor_id: String,
    pub product_id: String,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    pub bus: Option<String>,
    pub device: Option<String>,
    pub device_node: Option<String>,
    pub device_node_exists: bool,
    pub supported: bool,
}

/// Look at sysfs instead of shelling out to lsusb. This still works when the
/// vendor PKCS#11 module says the token is unreadable.
///
/// The Linux sysfs walk has no Windows equivalent here, so other platforms
/// return an empty list. The HTTP service does not use this helper.
#[cfg(target_os = "linux")]
pub fn scan_usb_dongles() -> Vec<UsbDongle> {
    let base = Path::new("/sys/bus/usb/devices");
    let Ok(entries) = fs::read_dir(base) else {
        return Vec::new();
    };

    let mut dongles = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(vendor_id) = read_attr(&path, "idVendor") else {
            continue;
        };
        if !SUPPORTED_VENDOR_IDS.contains(&vendor_id.as_str()) {
            continue;
        }
        let Some(product_id) = read_attr(&path, "idProduct") else {
            continue;
        };

        let bus = read_attr(&path, "busnum");
        let device = read_attr(&path, "devnum");
        let device_node = match (&bus, &device) {
            (Some(bus), Some(device)) => {
                let bus_num = bus.parse::<u32>().ok();
                let dev_num = device.parse::<u32>().ok();
                bus_num
                    .zip(dev_num)
                    .map(|(bus, device)| format!("/dev/bus/usb/{bus:03}/{device:03}"))
            }
            _ => None,
        };

        let device_node_exists = device_node
            .as_deref()
            .map(|node| Path::new(node).exists())
            .unwrap_or(false);

        dongles.push(UsbDongle {
            sysfs_name: entry.file_name().to_string_lossy().to_string(),
            supported: SUPPORTED_VENDOR_IDS.contains(&vendor_id.as_str())
                && SUPPORTED_PRODUCT_IDS.contains(&product_id.as_str()),
            vendor_id,
            product_id,
            manufacturer: read_attr(&path, "manufacturer"),
            product: read_attr(&path, "product"),
            serial: read_attr(&path, "serial"),
            bus,
            device,
            device_node,
            device_node_exists,
        });
    }

    dongles.sort_by(|left, right| left.sysfs_name.cmp(&right.sysfs_name));
    dongles
}

#[cfg(not(target_os = "linux"))]
pub fn scan_usb_dongles() -> Vec<UsbDongle> {
    Vec::new()
}

#[cfg(target_os = "linux")]
fn read_attr(path: &Path, name: &str) -> Option<String> {
    fs::read_to_string(path.join(name))
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}
