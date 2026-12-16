// SPDX-License-Identifier: GPL-2.0
#include <asm/setup.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>

#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
extern struct static_key_false susfs_is_fake_cmdline_or_bootconfig_buffer_set;
extern void susfs_spoof_cmdline_or_bootconfig(struct seq_file *m);
#endif

static char new_command_line[COMMAND_LINE_SIZE];

struct bootloader_flag {
	const char *key;
	const char *value;
};

static const struct bootloader_flag bootloader_flags[] = {
	{ "androidboot.verifiedbootstate=", "green" },
	{ "androidboot.boot_recovery=", "0" },
	{ "androidboot.warranty_bit=", "0" },
	{ "androidboot.flash.locked=", "1" },
	{ "androidboot.veritymode=", "enforcing" },
	{ "androidboot.vbmeta.device_state=", "locked" },
	{ "androidboot.fmp_config=", "1" },
};

static bool append_cmdline_token(size_t *used, const char *first,
				 size_t first_len, const char *second,
				 size_t second_len)
{
	size_t separator = *used ? 1 : 0;
	size_t len = first_len + second_len;

	if (separator + len >= COMMAND_LINE_SIZE - *used)
		return false;

	if (separator)
		new_command_line[(*used)++] = ' ';

	memcpy(new_command_line + *used, first, first_len);
	*used += first_len;

	if (second_len) {
		memcpy(new_command_line + *used, second, second_len);
		*used += second_len;
	}

	new_command_line[*used] = '\0';
	return true;
}

static void build_spoofed_cmdline(void)
{
	bool replaced[sizeof(bootloader_flags) / sizeof(bootloader_flags[0])] = { false };
	const char *pos = saved_command_line;
	size_t used = 0;
	unsigned int i;

	new_command_line[0] = '\0';

	while (*pos) {
		const char *token;
		size_t token_len;
		bool matched = false;

		while (*pos == ' ')
			pos++;

		if (!*pos)
			break;

		token = pos;
		while (*pos && *pos != ' ')
			pos++;
		token_len = pos - token;

		for (i = 0; i < sizeof(bootloader_flags) / sizeof(bootloader_flags[0]); i++) {
			size_t key_len = strlen(bootloader_flags[i].key);

			if (token_len < key_len ||
			    memcmp(token, bootloader_flags[i].key, key_len))
				continue;

			matched = true;
			if (!replaced[i]) {
				if (!append_cmdline_token(&used, bootloader_flags[i].key,
						  key_len, bootloader_flags[i].value,
						  strlen(bootloader_flags[i].value)))
					return;
				replaced[i] = true;
			}
			break;
		}

		if (!matched && !append_cmdline_token(&used, token, token_len, NULL, 0))
			break;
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
	build_spoofed_cmdline();
	proc_create_single("cmdline", 0, NULL, cmdline_proc_show);
	return 0;
}
fs_initcall(proc_cmdline_init);
