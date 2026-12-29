// fib.idc - compute fib(15) with an iterative user function.
fib(n)
{
    a = 0;
    b = 1;
    i = 0;
    t = 0;
    while (i < n)
    {
        t = a + b;
        a = b;
        b = t;
        i = i + 1;
    }
    return a;
}
result = fib(15);
msg("fib(15)");
msg(result);
