rule Sightlines_imphash_5a800508_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-5a800508"
        date = "2026-12-10"
        campaign = "imphash-5a800508"
        family = ""
        hash = "266ba263d8b43f72f5d48f5d024bcdcf73ebc9702c5aa522e799549c3df84729"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-5a800508.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "ParseIntErrorkindEmptyInvalidDigitPosOverflowNegOverflowZero/rustc/3a70d0349fa378a10c3748f1a48742e61" ascii
        $s1 = "RefCell already borrowedCRYPTIFY_KEYHash table capacity overflow/rust/deps\\hashbrown-0.16.1\\src\\raw\\" ascii
        $s2 = "\" -fn() ->  + : punycode{}.llvm./rust/deps\\rustc-demangle-0.1.27\\src\\lib.rs" ascii
        $s3 = "too many active read locks on RwLock/rustc/3a70d0349fa378a10c3748f1a48742e61505020f/library\\std\\src\\" ascii
        $s4 = "<unnamed>/rustc/3a70d0349fa378a10c3748f1a48742e61505020f/library\\std\\src\\panicking.rs" ascii
        $s5 = "Once instance has previously been poisoned/rustc/3a70d0349fa378a10c3748f1a48742e61505020f/library\\st" ascii
        $s6 = "/rustc/3a70d0349fa378a10c3748f1a48742e61505020f/library\\std\\src\\..\\..\\backtrace\\src\\symbolize\\mod.rs" ascii
        $s7 = "/rustc/3a70d0349fa378a10c3748f1a48742e61505020f/library\\core\\src\\panicking.rs" ascii
        $s8 = "/rustc/3a70d0349fa378a10c3748f1a48742e61505020f/library\\alloc\\src\\raw_vec\\mod.rs" ascii
        $s9 = "/rustc/3a70d0349fa378a10c3748f1a48742e61505020f/library\\core\\src\\unicode\\printable.rs" ascii
        $s10 = "Microsoft EdgeFirefoxZenProgramFilesProgramFiles(x86)LOCALAPPDATA" ascii
        $s11 = "internal error: entered unreachable code/rustc/3a70d0349fa378a10c3748f1a48742e61505020f/library\\std\\" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 3999744 and 12 of them
}
