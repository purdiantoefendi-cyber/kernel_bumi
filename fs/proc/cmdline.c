// SPDX-License-Identifier: GPL-2.0
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <asm/setup.h>

#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
extern struct static_key_false susfs_is_fake_cmdline_or_bootconfig_buffer_set;
extern void susfs_spoof_cmdline_or_bootconfig(struct seq_file *m);
#endif

#ifdef CONFIG_PROC_CMDLINE_SPOOF
enum {
        FLAG_DELETE = 0,
        FLAG_REPLACE,
};

static char new_command_line[COMMAND_LINE_SIZE];
#endif

static int cmdline_proc_show(struct seq_file *m, void *v)
{
        /* Always expose real cmdline to init and system/root daemons */
        if (current->pid == 1 || current_uid().val < 10000) {
                seq_puts(m, saved_command_line);
                seq_putc(m, '\n');
                return 0;
        }

#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
        if (static_branch_likely(&susfs_is_fake_cmdline_or_bootconfig_buffer_set)) {
                susfs_spoof_cmdline_or_bootconfig(m);
                seq_putc(m, '\n');
                return 0;
        }
#endif
#ifdef CONFIG_PROC_CMDLINE_SPOOF
        seq_puts(m, new_command_line);
#else
        seq_puts(m, saved_command_line);
#endif
        seq_putc(m, '\n');
        return 0;
}

#ifdef CONFIG_PROC_CMDLINE_SPOOF
static int process_flag(int replace, const char *flag, const char *new_var)
{
        char *start_flag, *end_flag, *next_flag;
        char *buf_end = new_command_line + COMMAND_LINE_SIZE - 1;
        size_t rest_len, flag_len, cmd_len, flag_key_len, nvar_len, space_left;
        int ret = 0;

        if (!flag || !*flag)
                return 0;

        flag_key_len = strlen(flag);

        /* Remove all instances of the flag first */
        while ((start_flag = strnstr(new_command_line, flag,
                                     COMMAND_LINE_SIZE - 1)) != NULL) {
                end_flag = strnchr(start_flag, buf_end - start_flag, ' ');
                if (!end_flag) {
                        end_flag = start_flag + strnlen(start_flag,
                                                        buf_end - start_flag);
                        next_flag = end_flag;
                        rest_len = 0;
                } else {
                        next_flag = end_flag + 1;
                        rest_len = strnlen(next_flag, buf_end - next_flag);
                }

                flag_len = (size_t)(next_flag - start_flag);

                if (rest_len)
                        memmove(start_flag, next_flag, rest_len);

                start_flag[rest_len] = '\0';
                /* Trim a trailing space left when removing the last token */
                if (start_flag > new_command_line && rest_len == 0 &&
                    start_flag[-1] == ' ')
                        start_flag[-1] = '\0';

                ret++;
                if (flag_len == 0)
                        break;
        }

        /* Re-append replaced flag once at the end if found */
        if (ret && replace && new_var) {
                cmd_len = strnlen(new_command_line, COMMAND_LINE_SIZE - 1);
                nvar_len = strlen(new_var);
                if (cmd_len < COMMAND_LINE_SIZE - 1) {
                        space_left = (COMMAND_LINE_SIZE - 1) - cmd_len;
                        if (cmd_len > 0 && space_left >= 1 + flag_key_len + nvar_len) {
                                scnprintf(new_command_line + cmd_len, space_left + 1,
                                          " %s%s", flag, new_var);
                        } else if (cmd_len == 0 && space_left >= flag_key_len + nvar_len) {
                                scnprintf(new_command_line, space_left + 1,
                                          "%s%s", flag, new_var);
                        }
                }
        }

        return ret;
}

#endif

static int __init proc_cmdline_init(void)
{
#ifdef CONFIG_PROC_CMDLINE_SPOOF
        strlcpy(new_command_line, saved_command_line, COMMAND_LINE_SIZE);

        /*
         * Spoof bootloader flags seen by userspace to help pass
         * Play Integrity / SafetyNet checks.
         */
        process_flag(FLAG_REPLACE, "androidboot.verifiedbootstate=", "green");
        process_flag(FLAG_REPLACE, "androidboot.boot_recovery=", "0");
        process_flag(FLAG_REPLACE, "androidboot.flash.locked=", "1");
        process_flag(FLAG_REPLACE, "androidboot.veritymode=", "enforcing");
        process_flag(FLAG_REPLACE, "androidboot.vbmeta.device_state=", "locked");
#endif

        proc_create_single("cmdline", 0, NULL, cmdline_proc_show);
        return 0;
}
fs_initcall(proc_cmdline_init);
