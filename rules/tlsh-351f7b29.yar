rule Sightlines_tlsh_351f7b29_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-351f7b29"
        date = "2026-12-24"
        campaign = "tlsh-351f7b29"
        family = ""
        hash = "042de2ea39b4e828fcbec4844205f5cb514c70ebb0c1c6c6cd82a4a3277eedf5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-351f7b29.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "GCC: (x86_64-posix-seh-rev0, Built by MinGW-Builds project) 16.1.0" ascii
        $s1 = "C:/buildroot/x86_64-1610-posix-seh-ucrt-rt_v14-rev0/build/gcc-16.1.0/x86_64-w64-mingw32/libgcc" ascii
        $s2 = "C:\\buildroot\\x86_64-1610-posix-seh-ucrt-rt_v14-rev0\\build\\gcc-16.1.0\\x86_64-w64-mingw32\\libgcc" ascii
        $s3 = "SELECT origin_url,username_value,hex(password_value) FROM logins" ascii
        $s4 = "SELECT host_key,name,hex(encrypted_value),path,expires_utc,is_secure FROM cookies" ascii
        $s5 = "GNU C23 16.1.0 -mtune=core2 -march=nocona -g -g -g -O2 -O2 -O2 -fno-ident -fbuilding-libgcc -fno-sta" ascii
        $s6 = "C:/buildroot/src/gcc-16.1.0/libgcc/config/i386\\cygwin.S" ascii
        $s7 = "%LOCALAPPDATA%/Microsoft/Edge/User Data" ascii
        $s8 = "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data" ascii
        $s9 = "C:/buildroot/src/gcc-16.1.0/gcc/config/i386" ascii
        $s10 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii
        $s11 = "%LOCALAPPDATA%/Google/Chrome/User Data" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
