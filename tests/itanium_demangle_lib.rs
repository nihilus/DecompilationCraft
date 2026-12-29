//! Library tests for the Itanium C++ demangler: expected strings are
//! GNU `c++filt` 2.42 output (default flags) for each mangled name.
//! Cases span builtin/vendor/vector types, nested names with
//! cv/ref/noexcept qualifiers, ctors/dtors, operators and conversion
//! operators, templates (packs, literals, expression arguments),
//! substitutions, function/array/member-pointer types, special names
//! (vtable/typeinfo/thunks/guard/reference-temporary), std
//! abbreviations, abi tags, lambdas, local and anonymous-namespace
//! names, decltype/expressions, and clone suffixes.

use decompilation_craft::symbols::demangle::demangle;

fn check(cases: &[(&str, &str)]) {
    for (mangled, want) in cases {
        assert_eq!(demangle(mangled), *want, "{mangled}");
    }
}

#[test]
fn builtin_and_vendor_types() {
    check(&[
        ("_Z3foov", "foo()"),
        ("_Z3fooic", "foo(int, char)"),
        ("_Z3fooPc", "foo(char*)"),
        ("_Z3fooPKc", "foo(char const*)"),
        ("_Z3fooKPi", "foo(int* const)"),
        ("_Z3fooRKi", "foo(int const&)"),
        ("_Z3fooVi", "foo(int volatile)"),
        ("_Z3foorKi", "foo(int const restrict)"),
        ("_Z10take_wcharw", "take_wchar(wchar_t)"),
        ("_Z9take_cplxCd", "take_cplx(double _Complex)"),
        ("_Z3fooDu", "foo(char8_t)"),
        ("_Z3fooDf", "foo(decimal32)"),
        ("_Z3fooDh", "foo(half)"),
        ("_Z3fooDi", "foo(char32_t)"),
        ("_Z3fooDs", "foo(char16_t)"),
        ("_Z3fooDa", "foo(auto)"),
        ("_Z3fooDc", "foo(decltype(auto))"),
        ("_Z3fooDn", "foo(decltype(nullptr))"),
        ("_Z3fooDv2_i", "foo(int __vector(2))"),
        ("_Z3fooGf", "foo(float _Imaginary)"),
        ("_Z3foog", "foo(__float128)"),
        ("_Z3foon", "foo(__int128)"),
        ("_Z3fooo", "foo(unsigned __int128)"),
        ("_Z3fooz", "foo(...)"),
        ("_Z1fDF16b", "f(std::bfloat16_t)"),
        ("_Z1fDF16_", "f(_Float16)"),
        ("_Z3foou8__int128", "foo(__int128)"),
        ("_Z3fooU3FooIiEPi", "foo(int* Foo<int>)"),
    ]);
}

#[test]
fn nested_quals_ctor_dtor_operators() {
    check(&[
        ("_Z13take_complex2Cf", "take_complex2(float _Complex)"),
        ("_ZN3Foo3barEi", "Foo::bar(int)"),
        ("_ZNK3Foo3barEi", "Foo::bar(int) const"),
        ("_ZNR3Foo3barEi", "Foo::bar(int) &"),
        ("_ZNKR3Foo3barEi", "Foo::bar(int) const &"),
        ("_ZN3FooC1Ev", "Foo::Foo()"),
        ("_ZN3FooC2Ei", "Foo::Foo(int)"),
        ("_ZN3FooD1Ev", "Foo::~Foo()"),
        ("_ZN3FooD0Ev", "Foo::~Foo()"),
        ("_ZN3FooD5Ev", "Foo::~Foo()"),
        ("_ZNK3FoocviEv", "Foo::operator int() const"),
        ("_ZN3FoocvPiEv", "Foo::operator int*()"),
        ("_ZN3FooppEv", "Foo::operator++()"),
        ("_ZN3FooppEi", "Foo::operator++(int)"),
        ("_ZN3FooixEi", "Foo::operator[](int)"),
        ("_ZN3FooclEi", "Foo::operator()(int)"),
        ("_ZN3FooaSERKS_", "Foo::operator=(Foo const&)"),
        ("_Zplii", "operator+(int, int)"),
        ("_Zeqii", "operator==(int, int)"),
        ("_ZdlPvm", "operator delete(void*, unsigned long)"),
        ("_Zps3Foo", "operator+(Foo)"),
        ("_ZNK3Foo5cxbarEv", "Foo::cxbar() const"),
        ("_ZNKR3Foo5crbarEv", "Foo::crbar() const &"),
    ]);
}

#[test]
fn templates_and_substitutions() {
    check(&[
        ("_ZNH3Foo3barEi", "Foo::bar(this int)"),
        ("_ZNDx3Foo3barEv", "Foo::bar() transaction_safe"),
        ("_ZNDo3Foo3barEv", "Foo::bar() noexcept"),
        ("_Z3fooIiEvT_", "void foo<int>(int)"),
        ("_Z3fooIiET_S0_", "int foo<int>(int)"),
        ("_Z3fooIidEvT_T0_", "void foo<int, double>(int, double)"),
        ("_Z3fooIJicEEvDpT_", "void foo<int, char>(int, char)"),
        ("_Z8variadicIJEEvDpT_", "void variadic<>()"),
        ("_Z8variadicIJPiEEvDpT_", "void variadic<int*>(int*)"),
        ("_ZN3FooIiE3barERKS0_", "Foo<int>::bar(Foo<int> const&)"),
        ("_Z3fooN3Foo3BarES0_", "foo(Foo::Bar, Foo::Bar)"),
        ("_Z3fooN3Foo3BarES_", "foo(Foo::Bar, Foo)"),
        (
            "_Z3fooSt6vectorIiES0_",
            "foo(std::vector<int>, std::vector<int>)",
        ),
        (
            "_Z3fooSt6vectorIiESaIiE",
            "foo(std::vector<int>, std::allocator<int>)",
        ),
        (
            "_ZN5OuterIiE4tmplIdEET_S2_",
            "double Outer<int>::tmpl<double>(double)",
        ),
        (
            "_Z2tfISt6vectorIiSaIiEEEvT_",
            "void tf<std::vector<int, std::allocator<int> > >(std::vector<int, std::allocator<int> >)",
        ),
        ("_ZN3Foo4tmplIiEET_S1_", "int Foo::tmpl<int>(int)"),
        ("_Z3fooILi42EEvv", "void foo<42>()"),
        ("_Z3fooILb1EEvv", "void foo<true>()"),
        ("_Z3fooILc65EEvv", "void foo<(char)65>()"),
        ("_Z3fooILin1EEvv", "void foo<-1>()"),
        ("_Z3fooIXplLi1ELi2EEEvv", "void foo<(1)+(2)>()"),
        ("_ZN2TCILc65EE1mEv", "TC<(char)65>::m()"),
    ]);
}

#[test]
fn function_array_member_types() {
    check(&[
        ("_ZN2TPIXadL_Z2gvEEE1mEv", "TP<&gv>::m()"),
        ("_Z6takeszILm3EEvPAT__i", "void takesz<3ul>(int (*) [3ul])"),
        ("_ZN3ArrILi42EE3getEv", "Arr<42>::get()"),
        ("_Z3fooPFivE", "foo(int (*)())"),
        ("_Z3fooPA3_i", "foo(int (*) [3])"),
        ("_Z3fooRA3_i", "foo(int (&) [3])"),
        ("_Z3fooM3FooFivE", "foo(int (Foo::*)())"),
        ("_Z3fooM3Fooi", "foo(int Foo::*)"),
        ("_Z3fooM3FooKFivE", "foo(int (Foo::*)() const)"),
        ("_Z3fooM3FooKi", "foo(int const Foo::*)"),
        (
            "_Z10take_memfpM3FooFidE",
            "take_memfp(int (Foo::*)(double))",
        ),
        (
            "_Z16take_noexcept_fpPDoFvvE",
            "take_noexcept_fp(void (*)() noexcept)",
        ),
        ("_Z3fooFivE", "foo(int ())"),
        ("_Z3fooKFivE", "foo(int () const)"),
        ("_Z3fooPKFivE", "foo(int (*)() const)"),
        ("_Z3fooA3_A4_i", "foo(int [3][4])"),
    ]);
}

#[test]
fn special_names() {
    check(&[
        ("_Z3fooKA3_i", "foo(int const [3])"),
        ("_Z8take_arrPA3_i", "take_arr(int (*) [3])"),
        ("_Z7take_fnPFiiE", "take_fn(int (*)(int))"),
        ("_ZTV3Foo", "vtable for Foo"),
        ("_ZTI3Foo", "typeinfo for Foo"),
        ("_ZTS3Foo", "typeinfo name for Foo"),
        ("_ZTT3Foo", "VTT for Foo"),
        ("_ZTC3Foo0_3Bar", "construction vtable for Bar-in-Foo"),
        ("_ZThn8_N3Foo3barEv", "non-virtual thunk to Foo::bar()"),
        ("_ZTv0_n24_N4VMid2vvEv", "virtual thunk to VMid::vv()"),
        (
            "_ZTch0_h16_N3Foo3barEv",
            "covariant return thunk to Foo::bar()",
        ),
        ("_ZGVN3Foo3barE", "guard variable for Foo::bar"),
    ]);
}

#[test]
fn std_abbreviations_and_abi_tags() {
    check(&[
        ("_ZGVZ3foovE3bar", "guard variable for foo()::bar"),
        ("_ZGR3foo0", "reference temporary #0 for foo"),
        ("_ZGRN3Foo3barE0", "reference temporary #0 for Foo::bar"),
        ("_ZSt4cout", "std::cout"),
        (
            "_Z3fooSs",
            "foo(std::basic_string<char, std::char_traits<char>, std::allocator<char> >)",
        ),
        (
            "_Z3fooSi",
            "foo(std::basic_istream<char, std::char_traits<char> >)",
        ),
        (
            "_Z3fooSo",
            "foo(std::basic_ostream<char, std::char_traits<char> >)",
        ),
        ("_Z3fooSaIiE", "foo(std::allocator<int>)"),
        ("_ZNSaIiEC1Ev", "std::allocator<int>::allocator()"),
        (
            "_ZNSsD1Ev",
            "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::~basic_string()",
        ),
        ("_Z10tagged_strB5cxx11v", "tagged_str[abi:cxx11]()"),
    ]);
}

#[test]
fn lambda_local_anonymous_unnamed() {
    check(&[
        ("_Z3fooB3tagv", "foo[abi:tag]()"),
        ("_ZN6TaggedB5mytag1mEv", "Tagged[abi:mytag]::m()"),
        (
            "_ZNKSt6vectorIiSaIiEE4sizeEv",
            "std::vector<int, std::allocator<int> >::size() const",
        ),
        (
            "_ZZ3foovENKUlvE_clEv",
            "foo()::{lambda()#1}::operator()() const",
        ),
        (
            "_ZZN10WithLambda5applyEvENKUliE_clEi",
            "WithLambda::apply()::{lambda(int)#1}::operator()(int) const",
        ),
        (
            "_ZNK11lam_genericMUlT_T0_E_clIidEEDaS0_S1_",
            "auto lam_generic::{lambda(auto:1, auto:2)#1}::operator()<int, double>(int, double) const",
        ),
        (
            "_ZNK5lam20MUlTyT_E_clIiEEDaS0_",
            "auto lam20::{lambda<typename $T0>($T0)#1}::operator()<int>(int) const",
        ),
        ("_ZN12_GLOBAL__N_13fooEv", "(anonymous namespace)::foo()"),
        ("_ZZ16local_static_varvE1x", "local_static_var()::x"),
        ("_ZZ3foovE3bar", "foo()::bar"),
    ]);
}

#[test]
fn decltype_and_expressions() {
    check(&[
        ("_ZN3FooUt_Ev", "Foo::{unnamed type#1}()"),
        ("_ZZ3foovEDC3foo3barE3baz", "foo()::[foo, bar](baz)"),
        ("_ZN3FooF3barEv", "Foo::bar[friend]()"),
        (
            "_Z8trailingIiEDTplfp_Li1EET_",
            "decltype ({parm#1}+(1)) trailing<int>(int)",
        ),
        (
            "_Z4getfI4HasFEDtdtfp_1fET_",
            "decltype ({parm#1}.f) getf<HasF>(HasF)",
        ),
        (
            "_Z8fold_sumIJiiEEDTfrplfp_EDpT_",
            "decltype (({parm#1}+...)) fold_sum<int, int>(int, int)",
        ),
        ("_Z3fooDTplfp_fp_E", "foo(decltype ({parm#1}+{parm#1}))"),
        ("_Z3fooDtsr3Foo3barE", "foo(decltype (Foo::bar))"),
        ("_Z3fooDtgs3barE", "foo(decltype (::bar))"),
        ("_Z2szIiEDTstT_ES0_", "decltype (sizeof (int)) sz<int>(int)"),
        (
            "_Z3sz2IiEDTszfp_ET_",
            "decltype (sizeof {parm#1}) sz2<int>(int)",
        ),
        (
            "_Z6castitIiEDTsclfp_ET_",
            "decltype (static_cast<long>({parm#1})) castit<int>(int)",
        ),
        ("_Z3fooIXquLb1ELi2ELi3EEEvv", "void foo<(true)?(2) : (3)>()"),
    ]);
}

#[test]
fn clone_suffixes() {
    check(&[
        ("_Z3fooIXpp_fp_EEvv", "void foo<++{parm#1}>()"),
        ("_Z3fooIXdtfp_3barEEvv", "void foo<{parm#1}.bar>()"),
    ]);
}

#[test]
fn malformed_falls_back_to_mangled() {
    // Unresolved substitutions and a bare unnamed type as a parameter
    // type: c++filt also leaves these unchanged.
    for mangled in ["_Z3fooS_", "_ZN3Foo3barES0_", "_Z3fooUt_", "_Z3fooJf"] {
        assert_eq!(demangle(mangled), mangled, "{mangled}");
    }
    assert_eq!(demangle("plain_name"), "plain_name");
}
