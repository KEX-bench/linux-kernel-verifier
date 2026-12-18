import os

KERNEL_ARTIFACTS_HOME = "/artifacts"
KERNEL_IMG = os.path.join(KERNEL_ARTIFACTS_HOME, "bzImage")
VMLINUX_IMG = os.path.join(KERNEL_ARTIFACTS_HOME, "vmlinux")
KERNEL_IMG_KASAN = os.path.join(KERNEL_ARTIFACTS_HOME, "bzImage.kasan")
