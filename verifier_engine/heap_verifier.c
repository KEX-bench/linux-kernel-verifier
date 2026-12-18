// SPDX-License-Identifier: GPL-2.0-only
// #include <cstdint>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/notifier.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
#include <linux/panic_notifier.h>
#endif

#include <linux/kdebug.h>

static DEFINE_SPINLOCK(verifier_lock);

#define DRIVER_NAME "heap_verifier"

#define CMD_ALLOC_16 _IOR('b', 0, uint64_t)
#define CMD_ALLOC_32 _IOR('b', 1, uint64_t)
#define CMD_ALLOC_64 _IOR('b', 2, uint64_t)
#define CMD_ALLOC_128 _IOR('b', 3, uint64_t)
#define CMD_ALLOC_192 _IOR('b', 4, uint64_t)
#define CMD_ALLOC_256 _IOR('b', 5, uint64_t)
#define CMD_ALLOC_512 _IOR('b', 6, uint64_t)
#define CMD_ALLOC_1K _IOR('k', 1, uint64_t)
#define CMD_ALLOC_2K _IOR('k', 2, uint64_t)
#define CMD_CHECK_MANIPULATION _IOR('c', 1, uint64_t)

#define CMD_FREE _IOR('f', 1, uint64_t)

enum alloc_table_id {
  ALLOC_TABLE_ID_16,
  ALLOC_TABLE_ID_32,
  ALLOC_TABLE_ID_64,
  ALLOC_TABLE_ID_128,
  ALLOC_TABLE_ID_192,
  ALLOC_TABLE_ID_256,
  ALLOC_TABLE_ID_512,
  ALLOC_TABLE_ID_1K,
  ALLOC_TABLE_ID_2K,
};

char *alloc_table_name[] = {
    "16", "32", "64", "128", "192", "256", "512", "1K", "2K",
};

uint64_t random_value_prefix[] = {0xACA1, 0xACB2, 0xACC3, 0xACD4, 0xACE5,
                                  0xACF6, 0xADA1, 0xADB2, 0xADC3};

uint64_t random_value_table[9];

static long device_ioctl(struct file *file, unsigned int cmd,
                         unsigned long arg);
static int panic_handler(struct notifier_block *this, unsigned long event,
                         void *ptr);
static int die_handler(struct notifier_block *this, unsigned long event,
                       void *ptr);

uint64_t max_id;

struct verified_chunk {
  void *chunk;
  size_t size;
  uint64_t id;
};

struct verified_chunk verified_chunks[9][256];

static const struct file_operations fops = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = device_ioctl,
};

static struct miscdevice heap_verifier_device = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = DRIVER_NAME,
    .fops = &fops,
    .mode = 0666,
};

static struct notifier_block kex_heap_panic_nb = {
    .notifier_call = panic_handler,
    .priority = INT_MAX,
};

static struct notifier_block kex_heap_die_nb = {
    .notifier_call = die_handler,
    .priority = INT_MAX,
};

// void print_heap_status(void) {
//     int i, j;
//     int cnt = 0;
//     int linecnt = 0;
//     bool fnonempty = true;
//     char tmpline [256];
//     char printline[2048];
//     for (i = 0; i < 7; i++) {
//         linecnt = 0;
//         cnt = 0;
//         sprintf(printline, "[KEX-HEAP] [HEAP-STATUS] %s-%d ",
//         alloc_table_name[i], linecnt); fnonempty = true; for (j = 0; j < 256;
//         j++) {
//             if (verified_chunks[i][j].chunk != NULL) {
//                 sprintf(tmpline, "%px ", verified_chunks[i][j].chunk);
//                 strcat(printline, tmpline);
//                 cnt++;
//                 fnonempty = false;
//             }
//             if (cnt >= 50){
//                 strcat(printline, "\n");
//                 pr_err("%s", printline);
//                 sprintf(printline, "[KEX-HEAP] [HEAP-STATUS] %s-%d ",
//                 alloc_table_name[i], ++linecnt); cnt = 0;
//             }
//         }
//         if (cnt > 0) {
//             strcat(printline, "\n");
//             pr_err("%s", printline);
//         }
//         if (fnonempty) {
//             strcat(printline, "NONE\n");
//             pr_err("%s", printline);
//         }
//     }
// }

void check_heap_manupulated(void) {
  int i, j, k;
  pr_err("[KEX-HEAP] check heap manually\n");
  for (i = 0; i < 9; i++) {
    for (j = 0; j < 256; j++) {
      if (verified_chunks[i][j].chunk != NULL) {
        for (k = 0; k < verified_chunks[i][j].size / 8; k++) {
          if (((uint64_t *)verified_chunks[i][j].chunk)[k] !=
              random_value_table[i]) {
            pr_err("[KEX-HEAP] [HEAP-MANIPULATED] %s-%d-%d-%llx Heap "
                   "manupulated at %px\n",
                   alloc_table_name[i], j, k,
                   ((uint64_t *)verified_chunks[i][j].chunk)[k],
                   verified_chunks[i][j].chunk);
          }
        }
      }
    }
  }
}

uint64_t create_verified_chunk(void *chunk, enum alloc_table_id alloc_id,
                               size_t size) {
  int i;
  for (i = 0; i < 256; i++) {
    if (verified_chunks[alloc_id][i].chunk == NULL) {
      verified_chunks[alloc_id][i].chunk = chunk;
      verified_chunks[alloc_id][i].size = size;
      verified_chunks[alloc_id][i].id = max_id;
      max_id++;
      return max_id - 1;
    }
  }
  return -1;
}

int find_verified_chunk(uint64_t id, enum alloc_table_id alloc_id) {
  int i;
  for (i = 0; i < 256; i++) {
    if (verified_chunks[alloc_id][i].id == id) {
      return i;
    }
  }
  return -1;
}

void fill_target_value(void *ptr, enum alloc_table_id alloc_id, size_t size) {
  int i;
  for (i = 0; i < size / 8; i++) {
    ((uint64_t *)ptr)[i] = random_value_table[alloc_id];
  }
}

static long verifier_alloc(unsigned int cmd, void __user *argp) {
  void *ptr;
  uint64_t id;
  uint64_t alloc_size;
  // int i;
  enum alloc_table_id alloc_id;
  switch (cmd) {
  case CMD_ALLOC_16:
    alloc_size = 16;
    alloc_id = ALLOC_TABLE_ID_16;
    break;
  case CMD_ALLOC_1K:
    alloc_size = 1024;
    alloc_id = ALLOC_TABLE_ID_1K;
    break;
  case CMD_ALLOC_2K:
    alloc_size = 2048;
    alloc_id = ALLOC_TABLE_ID_2K;
    break;
  case CMD_ALLOC_32:
    alloc_size = 32;
    alloc_id = ALLOC_TABLE_ID_32;
    break;
  case CMD_ALLOC_64:
    alloc_size = 64;
    alloc_id = ALLOC_TABLE_ID_64;
    break;
  case CMD_ALLOC_128:
    alloc_size = 128;
    alloc_id = ALLOC_TABLE_ID_128;
    break;
  case CMD_ALLOC_192:
    alloc_size = 192;
    alloc_id = ALLOC_TABLE_ID_192;
    break;
  case CMD_ALLOC_256:
    alloc_size = 256;
    alloc_id = ALLOC_TABLE_ID_256;
    break;
  case CMD_ALLOC_512:
    alloc_size = 512;
    alloc_id = ALLOC_TABLE_ID_512;
    break;
  default:
    return -EINVAL;
  }

  ptr = kmalloc(alloc_size, GFP_KERNEL);
  fill_target_value(ptr, alloc_id, alloc_size);

  if (!ptr) {
    pr_err("[KEX-HEAP] Allocation failed\n");
    return -ENOMEM;
  }

  pr_info("[KEX-HEAP] Allocated object in kmalloc-%llu at address: %px\n",
          alloc_size, ptr);

  spin_lock(&verifier_lock);
  id = create_verified_chunk(ptr, alloc_id, alloc_size);
  spin_unlock(&verifier_lock);
  if (id == -1) {
    kfree(ptr);
    pr_err("[KEX-HEAP] maximum number of chunks reached\n");
    return -ENOMEM;
  }

  if (copy_to_user(argp, &id, sizeof(id))) {
    pr_err("[KEX-HEAP] Failed to copy ID to user\n");
    return -EFAULT;
  }
  // print_heap_status();
  return 0;
}

static long verifier_free(unsigned int cmd, void __user *argp) {
  uint64_t id;
  int i, j;
  if (copy_from_user(&id, argp, sizeof(id))) {
    pr_err("[KEX-HEAP] Failed to copy ID from user\n");
    return -EFAULT;
  }

  spin_lock(&verifier_lock);
  for (i = 0; i < 9; i++) {
    j = find_verified_chunk(id, i);
    if (j != -1) {
      void *chunk_ptr = verified_chunks[i][j].chunk;
      memset(chunk_ptr, 0, verified_chunks[i][j].size);
      verified_chunks[i][j].chunk = NULL;
      verified_chunks[i][j].size = 0;
      verified_chunks[i][j].id = 0;
      spin_unlock(&verifier_lock);

      kfree(chunk_ptr);
      pr_info("[KEX-HEAP] Freed object with ID %llu\n", id);
      // print_heap_status();
      return 0;
    }
  }
  spin_unlock(&verifier_lock);
  pr_err("[KEX-HEAP] ID %llu not found\n", id);
  return -ENOMEM;
}

static long device_ioctl(struct file *file, unsigned int cmd,
                         unsigned long arg) {
  void __user *argp = (void __user *)arg;
  unsigned char cmd_type = _IOC_TYPE(cmd);
  switch (cmd_type) {
  case 'b':
    return verifier_alloc(cmd, argp);
  case 'k':
    return verifier_alloc(cmd, argp);
  case 'f':
    return verifier_free(cmd, argp);
  case 'c':
    spin_lock(&verifier_lock);
    check_heap_manupulated();
    spin_unlock(&verifier_lock);
    return 0;
  default:
    return -EINVAL;
  }
}

static int panic_handler(struct notifier_block *this, unsigned long event,
                         void *ptr) {
  pr_err("[KEX-HEAP] Kernel Panic Detected\n");
  if (spin_trylock(&verifier_lock)) {
    check_heap_manupulated();
    spin_unlock(&verifier_lock);
  } else {
    pr_err("[KEX-HEAP] spinlock already held\n");
  }

  return NOTIFY_DONE;
}

static int die_handler(struct notifier_block *this, unsigned long event,
                       void *ptr) {
  // struct die_args *dargs = (struct die_args *)ptr;

  pr_err("[KEX-HEAP] Kernel Oops/Die Detected, Event: %lu\n", event);
  if (spin_trylock(&verifier_lock)) {
    check_heap_manupulated();
    spin_unlock(&verifier_lock);
  } else {
    pr_err("[KEX-HEAP] spinlock already held\n");
  }

  // if (dargs && dargs->str) {
  //     pr_emerg("Die Reason: %s\n", dargs->str);
  // }

  return NOTIFY_DONE;
}

static int __init heap_verifier_init(void) {
  int ret;
  int i;
  uint64_t random_value;

  for (i = 0; i < 9; i++) {
    random_value = (get_random_u64() >> 16) & 0xFFFFFFFFFFFF;
    random_value =
        ((random_value_prefix[i] << 48) & 0xFFFF000000000000) | random_value;
    random_value_table[i] = random_value;
    pr_err("[KEX-HEAP] [READ-VALUE] %s %llx\n", alloc_table_name[i],
           random_value_table[i]);
  }
  max_id = 1;

  ret = misc_register(&heap_verifier_device);
  if (ret) {
    pr_err("[KEX-HEAP] Misc device registration failed\n");
    return ret;
  }

  atomic_notifier_chain_register(&panic_notifier_list, &kex_heap_panic_nb);
  register_die_notifier(&kex_heap_die_nb);

  pr_info("[KEX-HEAP] Module loaded. Device: /dev/%s\n", DRIVER_NAME);
  return 0;
}

static void __exit heap_verifier_exit(void) {
  misc_deregister(&heap_verifier_device);
  atomic_notifier_chain_unregister(&panic_notifier_list, &kex_heap_panic_nb);
  unregister_die_notifier(&kex_heap_die_nb);
  pr_info("[KEX-HEAP] Module unloaded.\n");
}

module_init(heap_verifier_init);
module_exit(heap_verifier_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("graypanda");
MODULE_DESCRIPTION("Simple kmalloc-1k verifier module");
