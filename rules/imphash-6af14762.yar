rule Sightlines_imphash_6af14762_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-6af14762"
        date = "2026-12-20"
        campaign = "imphash-6af14762"
        family = ""
        hash = "75687620596877b0dde462e74ae12140d695b3c78df3c6c099d55717768dde42"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-6af14762.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " 2001-2024 Python Software Foundation. Copyright " wide
        $s1 = "Exception ignored while creating argument %zd for ctypes callback function %R" ascii
        $s2 = "The returned object is of the type POINTER(type(obj)). Note that if you" ascii
        $s3 = "'%.200s' object cannot be interpreted as ctypes.c_wchar_p" ascii
        $s4 = "Exception ignored while setting error for ctypes callback function %R" ascii
        $s5 = "Exception ignored on calling _ctypes.DictRemover" ascii
        $s6 = "'%.200s' object cannot be interpreted as ctypes.c_void_p" ascii
        $s7 = "'%.200s' object cannot be interpreted as ctypes.c_char_p" ascii
        $s8 = "Exception ignored on converting result of ctypes callback function %R" ascii
        $s9 = "should use byref(obj) which is much faster." ascii
        $s10 = "ctypes data type with a non-negative integer. Alternatively, you can subclass" ascii
        $s11 = "Exception ignored on calling ctypes callback function %R" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
