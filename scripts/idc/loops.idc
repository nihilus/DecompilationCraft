// loops.idc - exercise for/do-while/break/continue, nested if, an
// array a[i], string building with + concatenation and msg(), and a
// host walk of check_license (0x401180) to its ret instruction.
// The database host has no sprintf, so strings are built with +.
auto a;
i = 0;
for (i = 0; i < 10; i++)
{
    a[i] = i * i;
}

sum = 0;
mid = 0;
big = 0;
for (i = 0; i < 10; i++)
{
    if (i == 3)
    {
        continue;
    }
    if (i == 8)
    {
        break;
    }
    sum += a[i];
    if (a[i] >= 25)
    {
        if (a[i] >= 49)
        {
            big = big + 1;
        }
        else
        {
            mid = mid + 1;
        }
    }
}
msg("sum=" + sum + " mid=" + mid + " big=" + big);

n = 0;
dsum = 0;
do
{
    n = n + 1;
    dsum = dsum + n;
} while (n < 5);
msg("do-while n=" + n + " dsum=" + dsum);

once = 0;
do
{
    once = once + 1;
} while (once < 0);
msg("do-while once=" + once);

label = "";
for (i = 0; i < 4; i++)
{
    label = label + a[i] + ",";
}
msg(label);
msg("sum=" + sum);

ea = 0x401180;
count = 0;
while (ea != -1 && count < 10000)
{
    mnem = print_insn_mnem(ea);
    if (mnem == "")
    {
        break;
    }
    msg(get_disasm(ea));
    count = count + 1;
    if (mnem == "ret")
    {
        break;
    }
    ea = next_head(ea);
}
msg("count=" + count);
