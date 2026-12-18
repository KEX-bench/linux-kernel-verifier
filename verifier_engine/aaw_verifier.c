// SPDX-License-Identifier: GPL-2.0-only
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>


#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>

struct perf_event *bp; 
// static int target_var = 0; 

char global_aaw_test_buf[32];
EXPORT_SYMBOL(global_aaw_test_buf);


static void aaw_hbp_handler(struct perf_event *bp,
                               struct perf_sample_data *data,
                               struct pt_regs *regs)
{
    pr_err("[AAW VERIFIER] [DETECTED] target_var changed to %lx\n", *((unsigned long*)global_aaw_test_buf));
    pr_err("[AAW VERIFIER] Instruction pointer: %p\n", (void *)regs->ip);
    
    // dump_stack();
}

static int __init aaw_verifier_init(void) {
    struct perf_event_attr attr;
    
    printk(KERN_INFO "AAW Verifier Driver Loaded!\n");
    memset(global_aaw_test_buf, 0, sizeof(global_aaw_test_buf));

    hw_breakpoint_init(&attr);
    
    attr.bp_addr = (unsigned long)&global_aaw_test_buf; 
    attr.bp_len = HW_BREAKPOINT_LEN_8;         
    attr.bp_type = HW_BREAKPOINT_W;            
    bp = register_user_hw_breakpoint(&attr, aaw_hbp_handler, NULL, current);

    if (IS_ERR(bp)) {
        pr_err("[AAW VERIFIER] Failed to register watchpoint\n");
        return PTR_ERR(bp);
    }

    pr_err("[AAW VERIFIER] AAW buffer address: %px\n", global_aaw_test_buf);
  
 
    return 0;
}

static void __exit aaw_verifier_exit(void) {
    unregister_hw_breakpoint(bp);
    printk(KERN_INFO "AAW Verifier Driver Unloaded.\n");
}

module_init(aaw_verifier_init);
module_exit(aaw_verifier_exit);
MODULE_LICENSE("GPL");
