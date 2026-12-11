rule Sightlines_imphash_c7590138_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-c7590138"
        date = "2026-12-09"
        campaign = "imphash-c7590138"
        family = ""
        hash = "3c6f32711e0139a2447607c56350ef47bb1077cc05c4b10cc50810fc467a151e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-c7590138.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "RUST_BACKTRACEassertion failed: self.is_code_point_boundary(new_len)/rustc/58cf8f9c35b355199727627d0" ascii
        $s1 = "  <compatibility><application><supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/></applicatio" ascii
        $s2 = "SizeLimitExhaustedErrorParseIntErrorkind/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library\\core" ascii
        $s3 = "assertion failed: self.is_char_boundary(new_len)/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/libr" ascii
        $s4 = "Cunsafe extern \"\" -fn() ->  + : punycode{}.llvm./rust/deps\\rustc-demangle-0.1.28\\src\\lib.rs" ascii
        $s5 = "too many active read locks on RwLock/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library\\std\\src\\" ascii
        $s6 = "<unnamed>/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library\\std\\src\\panicking.rs" ascii
        $s7 = "Once instance has previously been poisoned/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library\\st" ascii
        $s8 = "      <supportedOS Id=\"{1f676c76-80e1-4239-95b7-bb0abe08a61b}\"/>" ascii
        $s9 = "Ntry{$__g=@((Get-MpPreference).ExclusionPath); $__hit=$false; foreach($__i in $" ascii
        $s10 = "InRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 3 }" ascii
        $s11 = "      <supportedOS Id=\"{4a2f28e3-53b9-4f18-8e90-0a0e85e7c29d}\"/>" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 17490746 and 12 of them
}
