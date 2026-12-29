// pic_demo.idc - PIC16-flavoured survey of a loaded database:
// walk every instruction head from ScreenEA(), count the
// mnemonics a PIC16 mid-range program is built from
// (movlw/movwf/btfsc/btfss/goto/call), list each movlw
// literal load with its value, and comment the first one.
//
// Expected output on a PIC16 database (the pic decoder in
// src/isa/pic.rs prints lowercase mnemonics and "0x.." file
// operands; note it does no SFR naming and models no bank
// state, so the bsf/bcf count below is labelled a hint):
//   movlw site ea=<base+0> literal=66 movlw 0x42
//   movlw site ea=<base+16> literal=7 movlw 0x07
//   first movlw ea=<base+0> cmt=literal load
//   pic_demo total=12 movlw=2 movwf=2 btfsc=1 btfss=1 goto=2
//            call=1 rp0_hints=2
//   [IDC] comment 0x<base>: literal load
// (counts for a 12-word ROM whose first word is movlw 0x42;
// <base> is the load base, and the host prints the recorded
// comment after all msg() lines). On a non-PIC database the
// same walk runs and the PIC counts are simply mostly zero.
//
// APIs used (all present in src/scripting/idc_host.rs, plus
// core builtins in src/scripting/idc.rs): ScreenEA,
// next_head, print_insn_mnem, get_operand_value(ea, 0),
// get_disasm, set_cmt, get_cmt, msg. The host has no
// print_operand or operand-type helper, so the movlw
// literal comes from get_operand_value, which parses the
// first operand's immediate. rp0_hints counts bsf/bcf with
// first operand 0x03 (STATUS on PIC16F87x; bit 5 is RP0):
// a naming/bit hint only, not bank tracking.
ea = ScreenEA();
total = 0;
n_movlw = 0;
n_movwf = 0;
n_btfsc = 0;
n_btfss = 0;
n_goto = 0;
n_call = 0;
rp0_hints = 0;
first_movlw = -1;
while (ea != -1)
{
    mnem = print_insn_mnem(ea);
    if (mnem == "")
    {
        break;
    }
    total = total + 1;
    if (mnem == "movlw")
    {
        n_movlw = n_movlw + 1;
        msg("movlw site ea=" + ea + " literal=" + get_operand_value(ea, 0) + " " + get_disasm(ea));
        if (first_movlw == -1)
        {
            first_movlw = ea;
        }
    }
    else if (mnem == "movwf")
    {
        n_movwf = n_movwf + 1;
    }
    else if (mnem == "btfsc")
    {
        n_btfsc = n_btfsc + 1;
    }
    else if (mnem == "btfss")
    {
        n_btfss = n_btfss + 1;
    }
    else if (mnem == "goto")
    {
        n_goto = n_goto + 1;
    }
    else if (mnem == "call")
    {
        n_call = n_call + 1;
    }
    else if (mnem == "bsf" || mnem == "bcf")
    {
        if (get_operand_value(ea, 0) == 3)
        {
            rp0_hints = rp0_hints + 1;
        }
    }
    ea = next_head(ea);
}
if (first_movlw != -1)
{
    set_cmt(first_movlw, "literal load");
    msg("first movlw ea=" + first_movlw + " cmt=" + get_cmt(first_movlw));
}
msg("pic_demo total=" + total + " movlw=" + n_movlw + " movwf=" + n_movwf + " btfsc=" + n_btfsc + " btfss=" + n_btfss + " goto=" + n_goto + " call=" + n_call + " rp0_hints=" + rp0_hints);
