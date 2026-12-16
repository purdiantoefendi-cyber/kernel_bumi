// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>

#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
extern struct static_key_false susfs_is_fake_cmdline_or_bootconfig_buffer_set;
extern void susfs_spoof_cmdline_or_bootconfig(struct seq_file *m);
#endif

/* EXTREME++: Bounded, buffer-safe cmdline token replacement engine. */
static void spoof_cmdline_token(char *str, const char *orig, const char *rep)
{
	char *p;
	size_t orig_len, rep_len;

	if (!str || !orig || !rep)
		return;

	orig_len = strlen(orig);
	rep_len = strlen(rep);
	if (!orig_len || rep_len > orig_len)
		return;

	while ((p = strstr(str, orig)) != NULL) {
		memcpy(p, rep, rep_len);
		if (orig_len > rep_len)
			memmove(p + rep_len, p + orig_len,
				strlen(p + orig_len) + 1);
	}
}

static int cmdline_proc_show(struct seq_file *m, void *v)
{
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	if (static_branch_likely(&susfs_is_fake_cmdline_or_bootconfig_buffer_set)) {
		susfs_spoof_cmdline_or_bootconfig(m);
		seq_putc(m, '\n');
		return 0;
	}
#endif
	/* Keep the real command line for init/AVB and ueventd. */
	if (current->pid == 1 || !strcmp(current->comm, "init") ||
	    !strcmp(current->comm, "ueventd")) {
		seq_puts(m, saved_command_line);
		seq_putc(m, '\n');
		return 0;
	}

	{
		char *spoofed = kstrdup(saved_command_line, GFP_KERNEL);

		if (spoofed) {
			spoof_cmdline_token(spoofed,
				"androidboot.verifiedbootstate=orange",
				"androidboot.verifiedbootstate=green");
			spoof_cmdline_token(spoofed,
				"androidboot.verifiedbootstate=yellow",
				"androidboot.verifiedbootstate=green");
			spoof_cmdline_token(spoofed,
				"androidboot.vbmeta.device_state=unlocked",
				"androidboot.vbmeta.device_state=locked");
			spoof_cmdline_token(spoofed,
				"androidboot.flash.locked=0",
				"androidboot.flash.locked=1");
			spoof_cmdline_token(spoofed,
				"androidboot.bootloader.locked=0",
				"androidboot.bootloader.locked=1");
			seq_puts(m, spoofed);
			kfree(spoofed);
		} else {
			seq_puts(m, saved_command_line);
		}
	}
	seq_putc(m, '\n');
	return 0;
}

static int __init proc_cmdline_init(void)
{
	proc_create_single("cmdline", 0, NULL, cmdline_proc_show);
	return 0;
}
fs_initcall(proc_cmdline_init);
