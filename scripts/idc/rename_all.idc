// rename_all.idc - walk up to 200 instruction heads from ScreenEA(),
// count heads whose mnemonic is "call", print the first 5 call-site
// addresses and the total. No string-search API is used: the host
// has no strstr/find, so print_insn_mnem() equality does the match.
ea = ScreenEA();
i = 0;
calls = 0;
shown = 0;
while (ea != -1 && i < 200)
{
    if (print_insn_mnem(ea) == "call")
    {
        calls = calls + 1;
        if (shown < 5)
        {
            msg(ea);
            shown = shown + 1;
        }
    }
    ea = next_head(ea);
    i = i + 1;
}
msg(calls);
