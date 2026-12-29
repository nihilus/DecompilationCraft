// functions.idc - print the function name at each of the first
// 51 heads from ScreenEA(), stopping earlier at the end of the
// head list; also print the segment name at the first head.
ea = ScreenEA();
count = 0;
while (ea != -1)
{
    if (count == 0)
    {
        msg(get_segm_name(ea));
    }
    msg(GetFunctionName(ea));
    count = count + 1;
    if (count > 50)
    {
        break;
    }
    ea = next_head(ea);
}
