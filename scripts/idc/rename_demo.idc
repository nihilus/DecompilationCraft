// rename_demo.idc - walk the first 5 instruction heads at
// check_license (0x401180) in the demo database, then rename it.
// The host applies renames after the run, so the last msg() shows
// the new name only if the host tracks pending renames in-script.
msg(GetFunctionName(0x401180));
msg(get_name(0x401180));
ea = 0x401180;
i = 0;
while (i < 5)
{
    msg(get_disasm(ea));
    ea = next_head(ea);
    i = i + 1;
}
set_name(0x401180, "check_license_renamed");
msg(GetFunctionName(0x401180));
