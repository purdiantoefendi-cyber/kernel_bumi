// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <asm/setup.h>

#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
extern struct static_key_false susfs_is_fake_cmdline_or_bootconfig_buffer_set;
extern void susfs_spoof_cmdline_or_bootconfig(struct seq_file *m);
#endif

static char new_command_line[COMMAND_LINE_SIZE];

static const struct {
	const char *flag;
	const char *value;
} cmdline_flags[] = {
	{ "androidboot.verifiedbootstate=", "green" },
	{ "androidboot.boot_recovery=", "0" },
	{ "androidboot.warranty_bit=", "0" },
	{ "androidboot.flash.locked=", "1" },
	{ "androidboot.veritymode=", "enforcing" },
	{ "androidboot.vbmeta.device_state=", "locked" },
	{ "androidboot.fmp_config=", "1" },
};

static void process_cmdline_flags(void)
{
	char command_line[COMMAND_LINE_SIZE];
	char *cursor, *token;
	size_t out_len = 0;
	unsigned int i;

	strlcpy(command_line, saved_command_line, sizeof(command_line));
	cursor = command_line;

	while ((token = strsep(&cursor, " ")) != NULL) {
		if (!*token)
			continue;

		for (i = 0; i < ARRAY_SIZE(cmdline_flags); i++) {
			size_t flag_len = strlen(cmdline_flags[i].flag);

			if (!strncmp(token, cmdline_flags[i].flag, flag_len)) {
				size_t token_len = strlen(token);
				size_t value_len = strlen(cmdline_flags[i].value);

				if (token_len - flag_len >= value_len)
					scnprintf(token + flag_len,
						  token_len - flag_len + 1, "%s",
						  cmdline_flags[i].value);
				else
					scnprintf(token, COMMAND_LINE_SIZE, "%s%s",
						  cmdline_flags[i].flag,
						  cmdline_flags[i].value);
				break;
			}
		}

		if (out_len && out_len < sizeof(new_command_line) - 1)
			new_command_line[out_len++] = ' ';

		if (out_len < sizeof(new_command_line) - 1) {
			size_t written = scnprintf(new_command_line + out_len,
					   sizeof(new_command_line) - out_len,
					   "%s", token);

			out_len += written;
		}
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
	seq_puts(m, new_command_line);
	seq_putc(m, '\n');
	return 0;
}

static int __init proc_cmdline_init(void)
{
	process_cmdline_flags();
	proc_create_single("cmdline", 0, NULL, cmdline_proc_show);
	return 0;
}
fs_initcall(proc_cmdline_init);
