rule Sightlines_tlsh_f14a553a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-f14a553a"
        date = "2026-12-04"
        campaign = "tlsh-f14a553a"
        family = ""
        hash = "478627e64ed2e91f962851802cd6ac28b9a2030fe6ac50777102d9e6224aaf52"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-f14a553a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "GCC: (MinGW-W64 x86_64-msvcrt-posix-seh, built by Brecht Sanders, r3) 14.2.0" ascii
        $s1 = "not enough space for format expansion (Please submit full bug report at https://gcc.gnu.org/bugs/):" ascii
        $s2 = "Error cleaning up spin_keys for thread %lu." ascii
        $s3 = "random_device::random_device(const std::string&): unsupported token" ascii
        $s4 = "random_device::random_device(const std::string&): device not available" ascii
        $s5 = "*N12_GLOBAL__N_121system_error_categoryE" ascii
        $s6 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii
        $s7 = "*N12_GLOBAL__N_122generic_error_categoryE" ascii
        $s8 = "basic_string::_S_construct null not valid" ascii
        $s9 = "std::basic_string<char, std::char_traits<char>, std::allocator<char> >" ascii
        $s10 = "basic_string: construction from null is not valid" ascii
        $s11 = "std::basic_iostream<char, std::char_traits<char> >" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
