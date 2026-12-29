//! MSVC demangler corpus, exercised through the public `demangle` entry.
//!
//! The main table is Wine's `test_demangle` cases from
//! `dlls/msvcrt/tests/cpp.c` (flags=0 `__unDName` expectations):
//! https://gitlab.winehq.org/wine/wine/-/raw/master/dlls/msvcrt/tests/cpp.c
//! Entries that need non-zero undname flags (name-only, no-MS-keywords,
//! no-this-type, ...) and the bare-datatype cases are excluded; see the
//! demangler's module comment for the formatting adaptations applied
//! (LLVM-style `) const` spacing, signed thunk offsets, comma spacing
//! matching Wine/undname).

use decompilation_craft::symbols::demangle::demangle;

#[test]
fn wine_undname_corpus() {
    let cases: [(&str, &str); 143] = [
        (
            "??0bad_alloc@std@@QAE@ABV01@@Z",
            "public: __thiscall std::bad_alloc::bad_alloc(class std::bad_alloc const &)",
        ),
        (
            "??0bad_alloc@std@@QAE@PBD@Z",
            "public: __thiscall std::bad_alloc::bad_alloc(char const *)",
        ),
        (
            "??0bad_cast@@AAE@PBQBD@Z",
            "private: __thiscall bad_cast::bad_cast(char const * const *)",
        ),
        (
            "??0bad_cast@@QAE@ABQBD@Z",
            "public: __thiscall bad_cast::bad_cast(char const * const &)",
        ),
        (
            "??0bad_cast@@QAE@ABV0@@Z",
            "public: __thiscall bad_cast::bad_cast(class bad_cast const &)",
        ),
        (
            "??0bad_exception@std@@QAE@ABV01@@Z",
            "public: __thiscall std::bad_exception::bad_exception(class std::bad_exception const &)",
        ),
        (
            "??0bad_exception@std@@QAE@PBD@Z",
            "public: __thiscall std::bad_exception::bad_exception(char const *)",
        ),
        (
            "??0?$basic_filebuf@DU?$char_traits@D@std@@@std@@QAE@ABV01@@Z",
            "public: __thiscall std::basic_filebuf<char,struct std::char_traits<char> >::basic_filebuf<char,struct std::char_traits<char> >(class std::basic_filebuf<char,struct std::char_traits<char> > const &)",
        ),
        (
            "??0?$basic_filebuf@DU?$char_traits@D@std@@@std@@QAE@PAU_iobuf@@@Z",
            "public: __thiscall std::basic_filebuf<char,struct std::char_traits<char> >::basic_filebuf<char,struct std::char_traits<char> >(struct _iobuf *)",
        ),
        (
            "??0?$basic_filebuf@DU?$char_traits@D@std@@@std@@QAE@W4_Uninitialized@1@@Z",
            "public: __thiscall std::basic_filebuf<char,struct std::char_traits<char> >::basic_filebuf<char,struct std::char_traits<char> >(enum std::_Uninitialized)",
        ),
        (
            "??0?$basic_filebuf@GU?$char_traits@G@std@@@std@@QAE@ABV01@@Z",
            "public: __thiscall std::basic_filebuf<unsigned short,struct std::char_traits<unsigned short> >::basic_filebuf<unsigned short,struct std::char_traits<unsigned short> >(class std::basic_filebuf<unsigned short,struct std::char_traits<unsigned short> > const &)",
        ),
        (
            "??0?$basic_filebuf@GU?$char_traits@G@std@@@std@@QAE@PAU_iobuf@@@Z",
            "public: __thiscall std::basic_filebuf<unsigned short,struct std::char_traits<unsigned short> >::basic_filebuf<unsigned short,struct std::char_traits<unsigned short> >(struct _iobuf *)",
        ),
        (
            "??0?$basic_filebuf@GU?$char_traits@G@std@@@std@@QAE@W4_Uninitialized@1@@Z",
            "public: __thiscall std::basic_filebuf<unsigned short,struct std::char_traits<unsigned short> >::basic_filebuf<unsigned short,struct std::char_traits<unsigned short> >(enum std::_Uninitialized)",
        ),
        (
            "??0?$basic_stringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAE@ABV01@@Z",
            "public: __thiscall std::basic_stringstream<char,struct std::char_traits<char>,class std::allocator<char> >::basic_stringstream<char,struct std::char_traits<char>,class std::allocator<char> >(class std::basic_stringstream<char,struct std::char_traits<char>,class std::allocator<char> > const &)",
        ),
        (
            "??0?$basic_stringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAE@ABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@1@H@Z",
            "public: __thiscall std::basic_stringstream<char,struct std::char_traits<char>,class std::allocator<char> >::basic_stringstream<char,struct std::char_traits<char>,class std::allocator<char> >(class std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> > const &,int)",
        ),
        (
            "??0?$basic_stringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAE@H@Z",
            "public: __thiscall std::basic_stringstream<char,struct std::char_traits<char>,class std::allocator<char> >::basic_stringstream<char,struct std::char_traits<char>,class std::allocator<char> >(int)",
        ),
        (
            "??0?$basic_stringstream@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QAE@ABV01@@Z",
            "public: __thiscall std::basic_stringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::basic_stringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >(class std::basic_stringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> > const &)",
        ),
        (
            "??0?$basic_stringstream@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QAE@ABV?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@1@H@Z",
            "public: __thiscall std::basic_stringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::basic_stringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >(class std::basic_string<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> > const &,int)",
        ),
        (
            "??0?$basic_stringstream@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QAE@H@Z",
            "public: __thiscall std::basic_stringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::basic_stringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >(int)",
        ),
        (
            "??0?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@QAE@ABV_Locinfo@1@I@Z",
            "public: __thiscall std::num_get<char,class std::istreambuf_iterator<char,struct std::char_traits<char> > >::num_get<char,class std::istreambuf_iterator<char,struct std::char_traits<char> > >(class std::_Locinfo const &,unsigned int)",
        ),
        (
            "??0?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@QAE@I@Z",
            "public: __thiscall std::num_get<char,class std::istreambuf_iterator<char,struct std::char_traits<char> > >::num_get<char,class std::istreambuf_iterator<char,struct std::char_traits<char> > >(unsigned int)",
        ),
        (
            "??0?$num_get@GV?$istreambuf_iterator@GU?$char_traits@G@std@@@std@@@std@@QAE@ABV_Locinfo@1@I@Z",
            "public: __thiscall std::num_get<unsigned short,class std::istreambuf_iterator<unsigned short,struct std::char_traits<unsigned short> > >::num_get<unsigned short,class std::istreambuf_iterator<unsigned short,struct std::char_traits<unsigned short> > >(class std::_Locinfo const &,unsigned int)",
        ),
        (
            "??0?$num_get@GV?$istreambuf_iterator@GU?$char_traits@G@std@@@std@@@std@@QAE@I@Z",
            "public: __thiscall std::num_get<unsigned short,class std::istreambuf_iterator<unsigned short,struct std::char_traits<unsigned short> > >::num_get<unsigned short,class std::istreambuf_iterator<unsigned short,struct std::char_traits<unsigned short> > >(unsigned int)",
        ),
        (
            "??0streambuf@@QAE@ABV0@@Z",
            "public: __thiscall streambuf::streambuf(class streambuf const &)",
        ),
        (
            "??0strstreambuf@@QAE@ABV0@@Z",
            "public: __thiscall strstreambuf::strstreambuf(class strstreambuf const &)",
        ),
        (
            "??0strstreambuf@@QAE@H@Z",
            "public: __thiscall strstreambuf::strstreambuf(int)",
        ),
        (
            "??0strstreambuf@@QAE@Q6APAXJ@ZS6AXPAX@Z@Z",
            "public: __thiscall strstreambuf::strstreambuf(void * (__cdecl*const)(long),void (__cdecl*const volatile)(void *))",
        ),
        (
            "??0strstreambuf@@QAE@PADH0@Z",
            "public: __thiscall strstreambuf::strstreambuf(char *,int,char *)",
        ),
        (
            "??0strstreambuf@@QAE@PAEH0@Z",
            "public: __thiscall strstreambuf::strstreambuf(unsigned char *,int,unsigned char *)",
        ),
        (
            "??0strstreambuf@@QAE@XZ",
            "public: __thiscall strstreambuf::strstreambuf(void)",
        ),
        (
            "??1__non_rtti_object@std@@UAE@XZ",
            "public: virtual __thiscall std::__non_rtti_object::~__non_rtti_object(void)",
        ),
        (
            "??1__non_rtti_object@@UAE@XZ",
            "public: virtual __thiscall __non_rtti_object::~__non_rtti_object(void)",
        ),
        (
            "??1?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@UAE@XZ",
            "public: virtual __thiscall std::num_get<char,class std::istreambuf_iterator<char,struct std::char_traits<char> > >::~num_get<char,class std::istreambuf_iterator<char,struct std::char_traits<char> > >(void)",
        ),
        (
            "??1?$num_get@GV?$istreambuf_iterator@GU?$char_traits@G@std@@@std@@@std@@UAE@XZ",
            "public: virtual __thiscall std::num_get<unsigned short,class std::istreambuf_iterator<unsigned short,struct std::char_traits<unsigned short> > >::~num_get<unsigned short,class std::istreambuf_iterator<unsigned short,struct std::char_traits<unsigned short> > >(void)",
        ),
        (
            "??4istream_withassign@@QAEAAV0@ABV0@@Z",
            "public: class istream_withassign & __thiscall istream_withassign::operator=(class istream_withassign const &)",
        ),
        (
            "??4istream_withassign@@QAEAAVistream@@ABV1@@Z",
            "public: class istream & __thiscall istream_withassign::operator=(class istream const &)",
        ),
        (
            "??4istream_withassign@@QAEAAVistream@@PAVstreambuf@@@Z",
            "public: class istream & __thiscall istream_withassign::operator=(class streambuf *)",
        ),
        (
            "??5std@@YAAAV?$basic_istream@DU?$char_traits@D@std@@@0@AAV10@AAC@Z",
            "class std::basic_istream<char,struct std::char_traits<char> > & __cdecl std::operator>>(class std::basic_istream<char,struct std::char_traits<char> > &,signed char &)",
        ),
        (
            "??5std@@YAAAV?$basic_istream@DU?$char_traits@D@std@@@0@AAV10@AAD@Z",
            "class std::basic_istream<char,struct std::char_traits<char> > & __cdecl std::operator>>(class std::basic_istream<char,struct std::char_traits<char> > &,char &)",
        ),
        (
            "??5std@@YAAAV?$basic_istream@DU?$char_traits@D@std@@@0@AAV10@AAE@Z",
            "class std::basic_istream<char,struct std::char_traits<char> > & __cdecl std::operator>>(class std::basic_istream<char,struct std::char_traits<char> > &,unsigned char &)",
        ),
        (
            "??6?$basic_ostream@GU?$char_traits@G@std@@@std@@QAEAAV01@P6AAAVios_base@1@AAV21@@Z@Z",
            "public: class std::basic_ostream<unsigned short,struct std::char_traits<unsigned short> > & __thiscall std::basic_ostream<unsigned short,struct std::char_traits<unsigned short> >::operator<<(class std::ios_base & (__cdecl*)(class std::ios_base &))",
        ),
        (
            "??6?$basic_ostream@GU?$char_traits@G@std@@@std@@QAEAAV01@PAV?$basic_streambuf@GU?$char_traits@G@std@@@1@@Z",
            "public: class std::basic_ostream<unsigned short,struct std::char_traits<unsigned short> > & __thiscall std::basic_ostream<unsigned short,struct std::char_traits<unsigned short> >::operator<<(class std::basic_streambuf<unsigned short,struct std::char_traits<unsigned short> > *)",
        ),
        (
            "??6?$basic_ostream@GU?$char_traits@G@std@@@std@@QAEAAV01@PBX@Z",
            "public: class std::basic_ostream<unsigned short,struct std::char_traits<unsigned short> > & __thiscall std::basic_ostream<unsigned short,struct std::char_traits<unsigned short> >::operator<<(void const *)",
        ),
        (
            "??9std@@YA_NPBDABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@0@@Z",
            "bool __cdecl std::operator!=(char const *,class std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> > const &)",
        ),
        (
            "??9std@@YA_NPBGABV?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@0@@Z",
            "bool __cdecl std::operator!=(unsigned short const *,class std::basic_string<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> > const &)",
        ),
        (
            "??A?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEAADI@Z",
            "public: char & __thiscall std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> >::operator[](unsigned int)",
        ),
        (
            "??A?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QBEABDI@Z",
            "public: char const & __thiscall std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> >::operator[](unsigned int) const",
        ),
        (
            "??A?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QAEAAGI@Z",
            "public: unsigned short & __thiscall std::basic_string<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::operator[](unsigned int)",
        ),
        (
            "??A?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QBEABGI@Z",
            "public: unsigned short const & __thiscall std::basic_string<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::operator[](unsigned int) const",
        ),
        (
            "?abs@std@@YAMABV?$complex@M@1@@Z",
            "float __cdecl std::abs(class std::complex<float> const &)",
        ),
        (
            "?abs@std@@YANABV?$complex@N@1@@Z",
            "double __cdecl std::abs(class std::complex<double> const &)",
        ),
        (
            "?abs@std@@YAOABV?$complex@O@1@@Z",
            "long double __cdecl std::abs(class std::complex<long double> const &)",
        ),
        (
            "?cin@std@@3V?$basic_istream@DU?$char_traits@D@std@@@1@A",
            "class std::basic_istream<char,struct std::char_traits<char> > std::cin",
        ),
        (
            "?do_get@?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@MBE?AV?$istreambuf_iterator@DU?$char_traits@D@std@@@2@V32@0AAVios_base@2@AAHAAG@Z",
            "protected: virtual class std::istreambuf_iterator<char,struct std::char_traits<char> > __thiscall std::num_get<char,class std::istreambuf_iterator<char,struct std::char_traits<char> > >::do_get(class std::istreambuf_iterator<char,struct std::char_traits<char> >,class std::istreambuf_iterator<char,struct std::char_traits<char> >,class std::ios_base &,int &,unsigned short &) const",
        ),
        (
            "?do_get@?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@MBE?AV?$istreambuf_iterator@DU?$char_traits@D@std@@@2@V32@0AAVios_base@2@AAHAAI@Z",
            "protected: virtual class std::istreambuf_iterator<char,struct std::char_traits<char> > __thiscall std::num_get<char,class std::istreambuf_iterator<char,struct std::char_traits<char> > >::do_get(class std::istreambuf_iterator<char,struct std::char_traits<char> >,class std::istreambuf_iterator<char,struct std::char_traits<char> >,class std::ios_base &,int &,unsigned int &) const",
        ),
        (
            "?do_get@?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@MBE?AV?$istreambuf_iterator@DU?$char_traits@D@std@@@2@V32@0AAVios_base@2@AAHAAJ@Z",
            "protected: virtual class std::istreambuf_iterator<char,struct std::char_traits<char> > __thiscall std::num_get<char,class std::istreambuf_iterator<char,struct std::char_traits<char> > >::do_get(class std::istreambuf_iterator<char,struct std::char_traits<char> >,class std::istreambuf_iterator<char,struct std::char_traits<char> >,class std::ios_base &,int &,long &) const",
        ),
        (
            "?do_get@?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@MBE?AV?$istreambuf_iterator@DU?$char_traits@D@std@@@2@V32@0AAVios_base@2@AAHAAK@Z",
            "protected: virtual class std::istreambuf_iterator<char,struct std::char_traits<char> > __thiscall std::num_get<char,class std::istreambuf_iterator<char,struct std::char_traits<char> > >::do_get(class std::istreambuf_iterator<char,struct std::char_traits<char> >,class std::istreambuf_iterator<char,struct std::char_traits<char> >,class std::ios_base &,int &,unsigned long &) const",
        ),
        (
            "?do_get@?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@MBE?AV?$istreambuf_iterator@DU?$char_traits@D@std@@@2@V32@0AAVios_base@2@AAHAAM@Z",
            "protected: virtual class std::istreambuf_iterator<char,struct std::char_traits<char> > __thiscall std::num_get<char,class std::istreambuf_iterator<char,struct std::char_traits<char> > >::do_get(class std::istreambuf_iterator<char,struct std::char_traits<char> >,class std::istreambuf_iterator<char,struct std::char_traits<char> >,class std::ios_base &,int &,float &) const",
        ),
        (
            "?_query_new_handler@@YAR6AHI@ZXZ",
            "int (__cdecl*__cdecl _query_new_handler(void))(unsigned int)",
        ),
        (
            "?register_callback@ios_base@std@@QAEXP6AXW4event@12@AAV12@H@ZH@Z",
            "public: void __thiscall std::ios_base::register_callback(void (__cdecl*)(enum std::ios_base::event,class std::ios_base &,int),int)",
        ),
        (
            "?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QAEAAV12@JW4seekdir@ios_base@2@@Z",
            "public: class std::basic_istream<char,struct std::char_traits<char> > & __thiscall std::basic_istream<char,struct std::char_traits<char> >::seekg(long,enum std::ios_base::seekdir)",
        ),
        (
            "?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QAEAAV12@V?$fpos@H@2@@Z",
            "public: class std::basic_istream<char,struct std::char_traits<char> > & __thiscall std::basic_istream<char,struct std::char_traits<char> >::seekg(class std::fpos<int>)",
        ),
        (
            "?seekg@?$basic_istream@GU?$char_traits@G@std@@@std@@QAEAAV12@JW4seekdir@ios_base@2@@Z",
            "public: class std::basic_istream<unsigned short,struct std::char_traits<unsigned short> > & __thiscall std::basic_istream<unsigned short,struct std::char_traits<unsigned short> >::seekg(long,enum std::ios_base::seekdir)",
        ),
        (
            "?seekg@?$basic_istream@GU?$char_traits@G@std@@@std@@QAEAAV12@V?$fpos@H@2@@Z",
            "public: class std::basic_istream<unsigned short,struct std::char_traits<unsigned short> > & __thiscall std::basic_istream<unsigned short,struct std::char_traits<unsigned short> >::seekg(class std::fpos<int>)",
        ),
        (
            "?seekoff@?$basic_filebuf@DU?$char_traits@D@std@@@std@@MAE?AV?$fpos@H@2@JW4seekdir@ios_base@2@H@Z",
            "protected: virtual class std::fpos<int> __thiscall std::basic_filebuf<char,struct std::char_traits<char> >::seekoff(long,enum std::ios_base::seekdir,int)",
        ),
        (
            "?seekoff@?$basic_filebuf@GU?$char_traits@G@std@@@std@@MAE?AV?$fpos@H@2@JW4seekdir@ios_base@2@H@Z",
            "protected: virtual class std::fpos<int> __thiscall std::basic_filebuf<unsigned short,struct std::char_traits<unsigned short> >::seekoff(long,enum std::ios_base::seekdir,int)",
        ),
        (
            "?set_new_handler@@YAP6AXXZP6AXXZ@Z",
            "void (__cdecl*__cdecl set_new_handler(void (__cdecl*)(void)))(void)",
        ),
        (
            "?str@?$basic_istringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEXABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@2@@Z",
            "public: void __thiscall std::basic_istringstream<char,struct std::char_traits<char>,class std::allocator<char> >::str(class std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> > const &)",
        ),
        (
            "?str@?$basic_istringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QBE?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@2@XZ",
            "public: class std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> > __thiscall std::basic_istringstream<char,struct std::char_traits<char>,class std::allocator<char> >::str(void) const",
        ),
        (
            "?str@?$basic_istringstream@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QAEXABV?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@2@@Z",
            "public: void __thiscall std::basic_istringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::str(class std::basic_string<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> > const &)",
        ),
        (
            "?str@?$basic_istringstream@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QBE?AV?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@2@XZ",
            "public: class std::basic_string<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> > __thiscall std::basic_istringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::str(void) const",
        ),
        (
            "?str@?$basic_ostringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEXABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@2@@Z",
            "public: void __thiscall std::basic_ostringstream<char,struct std::char_traits<char>,class std::allocator<char> >::str(class std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> > const &)",
        ),
        (
            "?str@?$basic_ostringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QBE?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@2@XZ",
            "public: class std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> > __thiscall std::basic_ostringstream<char,struct std::char_traits<char>,class std::allocator<char> >::str(void) const",
        ),
        (
            "?str@?$basic_ostringstream@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QAEXABV?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@2@@Z",
            "public: void __thiscall std::basic_ostringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::str(class std::basic_string<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> > const &)",
        ),
        (
            "?str@?$basic_ostringstream@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QBE?AV?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@2@XZ",
            "public: class std::basic_string<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> > __thiscall std::basic_ostringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::str(void) const",
        ),
        (
            "?str@?$basic_stringbuf@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEXABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@2@@Z",
            "public: void __thiscall std::basic_stringbuf<char,struct std::char_traits<char>,class std::allocator<char> >::str(class std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> > const &)",
        ),
        (
            "?str@?$basic_stringbuf@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QBE?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@2@XZ",
            "public: class std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> > __thiscall std::basic_stringbuf<char,struct std::char_traits<char>,class std::allocator<char> >::str(void) const",
        ),
        (
            "?str@?$basic_stringbuf@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QAEXABV?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@2@@Z",
            "public: void __thiscall std::basic_stringbuf<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::str(class std::basic_string<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> > const &)",
        ),
        (
            "?str@?$basic_stringbuf@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QBE?AV?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@2@XZ",
            "public: class std::basic_string<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> > __thiscall std::basic_stringbuf<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::str(void) const",
        ),
        (
            "?str@?$basic_stringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEXABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@2@@Z",
            "public: void __thiscall std::basic_stringstream<char,struct std::char_traits<char>,class std::allocator<char> >::str(class std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> > const &)",
        ),
        (
            "?str@?$basic_stringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QBE?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@2@XZ",
            "public: class std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> > __thiscall std::basic_stringstream<char,struct std::char_traits<char>,class std::allocator<char> >::str(void) const",
        ),
        (
            "?str@?$basic_stringstream@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QAEXABV?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@2@@Z",
            "public: void __thiscall std::basic_stringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::str(class std::basic_string<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> > const &)",
        ),
        (
            "?str@?$basic_stringstream@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QBE?AV?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@2@XZ",
            "public: class std::basic_string<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> > __thiscall std::basic_stringstream<unsigned short,struct std::char_traits<unsigned short>,class std::allocator<unsigned short> >::str(void) const",
        ),
        (
            "?_Sync@ios_base@std@@0_NA",
            "private: static bool std::ios_base::_Sync",
        ),
        (
            "??_U@YAPAXI@Z",
            "void * __cdecl operator new[](unsigned int)",
        ),
        ("??_V@YAXPAX@Z", "void __cdecl operator delete[](void *)"),
        (
            "??X?$_Complex_base@M@std@@QAEAAV01@ABM@Z",
            "public: class std::_Complex_base<float> & __thiscall std::_Complex_base<float>::operator*=(float const &)",
        ),
        (
            "??Xstd@@YAAAV?$complex@M@0@AAV10@ABV10@@Z",
            "class std::complex<float> & __cdecl std::operator*=(class std::complex<float> &,class std::complex<float> const &)",
        ),
        ("?aaa@@YAHAAUbbb@@@Z", "int __cdecl aaa(struct bbb &)"),
        (
            "?aaa@@YAHBAUbbb@@@Z",
            "int __cdecl aaa(struct bbb & volatile)",
        ),
        ("?aaa@@YAHPAUbbb@@@Z", "int __cdecl aaa(struct bbb *)"),
        ("?aaa@@YAHQAUbbb@@@Z", "int __cdecl aaa(struct bbb * const)"),
        (
            "?aaa@@YAHRAUbbb@@@Z",
            "int __cdecl aaa(struct bbb * volatile)",
        ),
        (
            "?aaa@@YAHSAUbbb@@@Z",
            "int __cdecl aaa(struct bbb * const volatile)",
        ),
        ("??0aa.a@@QAE@XZ", "??0aa.a@@QAE@XZ"),
        (
            "??0aa$_3a@@QAE@XZ",
            "public: __thiscall aa$_3a::aa$_3a(void)",
        ),
        (
            "??2?$aaa@AAUbbb@@AAUccc@@AAU2@@ddd@1eee@2@QAEHXZ",
            "public: int __thiscall eee::eee::ddd::ddd::aaa<struct bbb &,struct ccc &,struct ccc &>::operator new(void)",
        ),
        (
            "?pSW@@3P6GHKPAX0PAU_tagSTACKFRAME@@0P6GH0K0KPAK@ZP6GPAX0K@ZP6GK0K@ZP6GK00PAU_tagADDRESS@@@Z@ZA",
            "int (__stdcall* pSW)(unsigned long,void *,void *,struct _tagSTACKFRAME *,void *,int (__stdcall*)(void *,unsigned long,void *,unsigned long,unsigned long *),void * (__stdcall*)(void *,unsigned long),unsigned long (__stdcall*)(void *,unsigned long),unsigned long (__stdcall*)(void *,void *,struct _tagADDRESS *))",
        ),
        ("?$_aaa@Vbbb@@", "_aaa<class bbb>"),
        (
            "?$aaa@Vbbb@ccc@@Vddd@2@",
            "aaa<class ccc::bbb,class ccc::ddd>",
        ),
        (
            "??0?$Foo@P6GHPAX0@Z@@QAE@PAD@Z",
            "public: __thiscall Foo<int (__stdcall*)(void *,void *)>::Foo<int (__stdcall*)(void *,void *)>(char *)",
        ),
        (
            "?Qux@Bar@@0PAP6AHPAV1@AAH1PAH@ZA",
            "private: static int (__cdecl** Bar::Qux)(class Bar *,int &,int &,int *)",
        ),
        ("?$AAA@$DBAB@", "AAA<`template-parameter257'>"),
        ("?$AAA@?C@", "AAA<`template-parameter-2'>"),
        ("?$AAA@PAUBBB@@", "AAA<struct BBB *>"),
        (
            "??$ccccc@PAVaaa@@@bar@bb@foo@@DGPAV0@PAV0@PAVee@@IPAPAVaaa@@1@Z",
            "private: static class bar * __stdcall foo::bb::bar::ccccc<class aaa *>(class bar *,class ee *,unsigned int,class aaa * *,class ee *)",
        ),
        (
            "?f@T@@QAEHQCY1BE@BO@D@Z",
            "public: int __thiscall T::f(char (volatile * const)[20][30])",
        ),
        (
            "?f@T@@QAEHQAY2BE@BO@CI@D@Z",
            "public: int __thiscall T::f(char (* const)[20][30][40])",
        ),
        (
            "?f@T@@QAEHQAY1BE@BO@$$CBD@Z",
            "public: int __thiscall T::f(char const (* const)[20][30])",
        ),
        (
            "??0?$Foo@U?$vector_c@H$00$01$0?1$0A@$0A@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@$0HPPPPPPP@@mpl@boost@@@@QAE@XZ",
            "public: __thiscall Foo<struct boost::mpl::vector_c<int,1,2,-2,0,0,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647> >::Foo<struct boost::mpl::vector_c<int,1,2,-2,0,0,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647> >(void)",
        ),
        (
            "?swprintf@@YAHPAGIPBGZZ",
            "int __cdecl swprintf(unsigned short *,unsigned int,unsigned short const *,...)",
        ),
        (
            "?vswprintf@@YAHPAGIPBGPAD@Z",
            "int __cdecl vswprintf(unsigned short *,unsigned int,unsigned short const *,char *)",
        ),
        (
            "?vswprintf@@YAHPA_WIPB_WPAD@Z",
            "int __cdecl vswprintf(wchar_t *,unsigned int,wchar_t const *,char *)",
        ),
        (
            "?swprintf@@YAHPA_WIPB_WZZ",
            "int __cdecl swprintf(wchar_t *,unsigned int,wchar_t const *,...)",
        ),
        (
            "??Xstd@@YAAEAV?$complex@M@0@AEAV10@AEBV10@@Z",
            "class std::complex<float> & __ptr64 __cdecl std::operator*=(class std::complex<float> & __ptr64,class std::complex<float> const & __ptr64)",
        ),
        (
            "?_Doraise@bad_cast@std@@MEBAXXZ",
            "protected: virtual void __cdecl std::bad_cast::_Doraise(void) const __ptr64",
        ),
        (
            "??$?DM@std@@YA?AV?$complex@M@0@ABMABV10@@Z",
            "class std::complex<float> __cdecl std::operator*<float>(float const &,class std::complex<float> const &)",
        ),
        (
            "?_R2@?BN@???$_Fabs@N@std@@YANAEBV?$complex@N@1@PEAH@Z@4NB",
            "double const `double __cdecl std::_Fabs<double>(class std::complex<double> const & __ptr64,int * __ptr64)'::`29'::_R2",
        ),
        (
            "??$run@XVTask_Render_Preview@@@QtConcurrent@@YA?AV?$QFuture@X@@PEAVTask_Render_Preview@@P82@EAAXXZ@Z",
            "class QFuture<void> __cdecl QtConcurrent::run<void,class Task_Render_Preview>(class Task_Render_Preview * __ptr64,void (__cdecl Task_Render_Preview::*)(void) __ptr64)",
        ),
        (
            "??_E?$TStrArray@$$BY0BAA@D$0BA@@@UAEPAXI@Z",
            "public: virtual void * __thiscall TStrArray<char [256],16>::`vector deleting destructor'(unsigned int)",
        ),
        ("??_R0?AVCC@DD@@@8", "class DD::CC `RTTI Type Descriptor'"),
        (
            "??$meth@FD@DD@CC@@QAE_NK@Z",
            "public: bool __thiscall CC::DD::meth<short,char>(unsigned long)",
        ),
        (
            "?func@@YAXPIFAH@Z",
            "void __cdecl func(int __unaligned * __restrict)",
        ),
        ("?x@@3PAY02HA", "int (* x)[3]"),
        (
            "?Qux@Bar@@0PAPAP6AHPAV1@AAH1PAH@ZA",
            "private: static int (__cdecl** * Bar::Qux)(class Bar *,int &,int &,int *)",
        ),
        ("?x@@3PAW4myenum@@A", "enum myenum * x"),
        (
            "?pfunc@@3PAY0E@P6AXF@ZA",
            "void (__cdecl*(* pfunc)[4])(short)",
        ),
        (
            "??$?0AEAVzzz@BB4@AA@@AEAV012@$0A@@?$pair@Vzzz@BB4@AA@@V123@@std@@QEAA@AEAVzzz@BB4@AA@@0@Z",
            "public: __cdecl std::pair<class AA::BB4::zzz,class AA::BB4::zzz>::pair<class AA::BB4::zzz,class AA::BB4::zzz><class AA::BB4::zzz & __ptr64,class AA::BB4::zzz & __ptr64,0>(class AA::BB4::zzz & __ptr64,class AA::BB4::zzz & __ptr64) __ptr64",
        ),
        (
            "??$?BH@?$foo@N@@QEAAHXZ",
            "public: __cdecl foo<double>::operator<int> int(void) __ptr64",
        ),
        (
            "??Bcastop@@QAEHXZ",
            "public: __thiscall castop::operator int(void)",
        ),
        (
            "??Bcastop@@QAE?BHXZ",
            "public: __thiscall castop::operator int const (void)",
        ),
        (
            "?pfield@@3PTAA@@DT1@",
            "char const volatile AA::* const volatile pfield",
        ),
        (
            "?ptititi1@@3PEQtititi@@IEQ1@",
            "unsigned int tititi::* __ptr64 __ptr64 ptititi1",
        ),
        (
            "?ptititi2@@3PERtititi@@IER1@",
            "unsigned int const tititi::* __ptr64 const __ptr64 ptititi2",
        ),
        (
            "?ptititi3@@3PEStititi@@IES1@",
            "unsigned int volatile tititi::* __ptr64 volatile __ptr64 ptititi3",
        ),
        (
            "?ptititi4@@3PETtititi@@IET1@",
            "unsigned int const volatile tititi::* __ptr64 const volatile __ptr64 ptititi4",
        ),
        (
            "?ptititi4v@@3RETtititi@@IET1@",
            "unsigned int const volatile tititi::* __ptr64 const volatile __ptr64 ptititi4v",
        ),
        (
            "?meth@AAA@@QFCEXXZ",
            "public: void __thiscall AAA::meth(void) volatile __unaligned",
        ),
        (
            "?RegisterModuleUninitializer@<CrtImplementationDetails>@@YAXP$AAVEventHandler@System@@@Z",
            "void __cdecl <CrtImplementationDetails>::RegisterModuleUninitializer(class System::EventHandler ^)",
        ),
        (
            "?RegisterModuleUninitializer@<CrtImplementationDetails>@@YAXBE$AAVEventHandler@System@@@Z",
            "void __cdecl <CrtImplementationDetails>::RegisterModuleUninitializer(class System::EventHandler % __ptr64 volatile)",
        ),
        ("?$AAA@XX", "AAA<void,void>"),
        ("?$AAA@", "AAA<>"),
        (
            "??$forward@AEAUFFIValue@?1??call@FFIFunctionBinder@@CAHPEAUlua_State@@@Z@@std@@YAAEAUFFIValue@?1??call@FFIFunctionBinder@@CAHPEAUxlua_State@@@Z@AEAU1?1??23@CAH0@Z@@Z",
            "struct `private: static int __cdecl FFIFunctionBinder::call(struct xlua_State * __ptr64)'::`2'::FFIValue & __ptr64 __cdecl std::forward<struct `private: static int __cdecl FFIFunctionBinder::call(struct lua_State * __ptr64)'::`2'::FFIValue & __ptr64>(struct `private: static int __cdecl FFIFunctionBinder::call(struct xlua_State * __ptr64)'::`2'::FFIValue & __ptr64)",
        ),
    ];
    for (idx, (mangled, want)) in cases.iter().enumerate() {
        assert_eq!(demangle(mangled), *want, "case {idx}: {mangled}");
    }
}

#[test]
fn directed_cases() {
    let cases: [(&str, &str); 8] = [
        (
            "?bar@Foo@@QBEHXZ",
            "public: int __thiscall Foo::bar(void) const",
        ),
        ("??_7Foo@@6B@", "const Foo::`vftable'"),
        ("??_R0?AVFoo@@@8", "class Foo `RTTI Type Descriptor'"),
        ("??_R2Foo@@8", "Foo::`RTTI Base Class Array'"),
        ("??_R3Foo@@8", "Foo::`RTTI Class Hierarchy Descriptor'"),
        ("??_R4Foo@@8", "Foo::`RTTI Complete Object Locator'"),
        ("?f@@YAX_W@Z", "void __cdecl f(wchar_t)"),
        ("?va@@YAXHDZZ", "void __cdecl va(int,char,...)"),
    ];
    for (mangled, want) in cases {
        assert_eq!(demangle(mangled), want, "{mangled}");
    }
}

#[test]
fn malformed_falls_back_unchanged() {
    for bad in ["?", "?foo", "?foo@@", "?foo@@Y", "??", "?a b@@YAXXZ"] {
        assert_eq!(demangle(bad), bad, "{bad:?}");
    }
}

#[test]
fn robustness_caps() {
    let deep = format!("?f@@YAX{}", "P".repeat(5000));
    assert_eq!(demangle(&deep), deep);
    let huge = "?".repeat(20000);
    assert_eq!(demangle(&huge), huge);
}
