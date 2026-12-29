// heads.idc - walk the first 8 instruction heads at 0x401180,
// print each disassembly, and count heads whose first byte is nonzero.
ea = 0x401180;
first = ea;
i = 0;
nonzero = 0;
while (i < 8)
{
    if (ea == -1)
    {
        break;
    }
    msg(get_disasm(ea));
    if (Byte(ea) != 0)
    {
        nonzero = nonzero + 1;
    }
    ea = next_head(ea);
    i = i + 1;
}
msg(nonzero);
msg(get_cmt(first));
set_cmt(first, "heads.idc: first head");
msg(get_cmt(first));
