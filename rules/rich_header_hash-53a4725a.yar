rule Sightlines_rich_header_hash_53a4725a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-53a4725a"
        date = "2026-12-09"
        campaign = "rich_header_hash-53a4725a"
        family = ""
        hash = "0b778ddc431399a3c8bc2204376bfff59dd74ba63d8c58d9a1ba4d15ed48d508"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-53a4725a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "no launch path; PE_STUB_DROP_DISK=1 or PE_STUB_ENABLE_INPROC=1disk blocked (225) -> retry loadpedisk" ascii
        $s1 = "RUST_BACKTRACE/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library\\alloc\\src\\wtf8\\mod.rs" ascii
        $s2 = "pe_stub_fail.logPE_STUB_DEBUGpe_stub_die.logmid > lenwindow size must be non-zeroPE_STUB_SKIP_INPROC" ascii
        $s3 = "SizeLimitExhaustedErrorParseIntErrorkind/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library\\core" ascii
        $s4 = "assertion failed: self.is_char_boundary(new_len)/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/libr" ascii
        $s5 = "Cunsafe extern \"\" -fn() ->  + : punycode{}.llvm./rust/deps\\rustc-demangle-0.1.28\\src\\lib.rs" ascii
        $s6 = "too many active read locks on RwLock/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library\\std\\src\\" ascii
        $s7 = "<unnamed>/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library\\std\\src\\panicking.rs" ascii
        $s8 = "e.dllPE_STUB_FORCE_DISKMicrosoft.UI.XamlMicrosoft.Windows.ApplicationModelWindowsAppRuntimeMicrosoft" ascii
        $s9 = "Once instance has previously been poisoned/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library\\st" ascii
        $s10 = "      <supportedOS Id=\"{1f676c76-80e1-4239-95b7-bb0abe08a61b}\"/>" ascii
        $s11 = "      <supportedOS Id=\"{4a2f28e3-53b9-4f18-8e90-0a0e85e7c29d}\"/>" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 12377040 and 12 of them
}
