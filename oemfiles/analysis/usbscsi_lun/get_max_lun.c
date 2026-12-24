#include <stdio.h>
#include <stdint.h>
#include <libusb-1.0/libusb.h>

#define VID 0x2ccf
#define PID 0x080a

/* Read-only standard USB Mass Storage Bulk-Only class request GET_MAX_LUN.
 * bmRequestType = 0xA1 (device-to-host, class, interface)
 * bRequest = 0xFE, wValue = 0, wIndex = interface 0, wLength = 1
 */
int main(void) {
    libusb_context *ctx = NULL;
    libusb_device_handle *h = NULL;
    unsigned char buf[1] = {0xff};
    int r = libusb_init(&ctx);
    if (r) { fprintf(stderr, "libusb_init %d\n", r); return 1; }
    h = libusb_open_device_with_vid_pid(ctx, VID, PID);
    if (!h) { fprintf(stderr, "device not found\n"); libusb_exit(ctx); return 1; }
    r = libusb_control_transfer(h, 0xA1, 0xFE, 0, 0, buf, 1, 1000);
    if (r < 0) {
        fprintf(stderr, "GET_MAX_LUN failed: %d (%s)\n", r, libusb_error_name(r));
        libusb_close(h); libusb_exit(ctx); return 2;
    }
    fprintf(stderr, "GET_MAX_LUN returned %d byte(s): 0x%02x (%u)\n", r, buf[0], buf[0]);
    printf("MAX_LUN %u\n", buf[0]);
    libusb_close(h); libusb_exit(ctx);
    return 0;
}
