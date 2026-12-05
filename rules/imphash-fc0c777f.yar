rule Sightlines_imphash_fc0c777f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-fc0c777f"
        date = "2026-11-28"
        campaign = "imphash-fc0c777f"
        family = ""
        hash = "1225a0dba35b415ffe2c64d8c50ed98f9790de5987d6679bff3aed1bbb5b1021"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-fc0c777f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "3oCPalVjD5p9wIEc9PGhv-qhQSgOMLka7mbK87iuqA2zbDJbFvW5GAA6fOWxAdFrKquXZT-di7yyQB4tCt1RvHbnq_KncHSeDnT1" ascii
        $s1 = "@?>FSW9EXjI2mPR5-aVmuHFN21qDMX8uG-OkI4vTtUbh7aQ6Web31P9UhKObYBNlqf45kF9yzbA8wYztQ9JtpM4uyesiVVsxIYqo" ascii
        $s2 = "Cw_ROu2jyrsYw9z8xAwjLeFWQiJ_LDE75MlrgOlWIRMVOgv3kK8-gI4UarZyGdu3eY-Am-4k3CZG6hUgqfHFFeJhB1oxpbmz7F40" ascii
        $s3 = "fH-BfjCcKsNmWQPaFhovXI2xtoIp5X_32O8UkGB6zaykxnyIHL0ZPy0N-lPDQR2FcdKhvyJrJKt7eUqWwH47wEGjOS85bXZDJYEQ" ascii
        $s4 = "iSBJN-tdy8BenmDzn6ZZ8tP9zsj5iKP1wx4vexguLbgODOPHBE7hBY6FIZh_DajF18JpcjovfAl8raGp3mWRhXfo0F7NMrmEoEAW" ascii
        $s5 = "zFebNePg33PtQYk2C24-S9MXx5MgaGYKRS7eBQh1QJOIsxwWL3ded7fE-6AqNAgUgWQl9I755Vm6nmi4m_Ht9KbYDhv7JbT3sMrp" ascii
        $s6 = "-ypWpJSsjZTLexNuAqiw_HBOMiBPPjeaiVWkmt0mzQbmZZEug56sSjH-YqJdBTrhn1RcgCg7pSrQ5twtoelx91fQaXjlpQnuMI8I" ascii
        $s7 = "oI7mYtTnG77TUbFLsDHRuk7wITpjOgUQ8Q788Mn7JedexfRxKczvZhCNlGJirtUb1Q0-_5NkKLaWaBMl52Oc3xd5M0vVB0dAIegY" ascii
        $s8 = "xgKk9XoqfPAaMLSY5Ht7NOqw1wDVkkBMjdAhlxyP8avyai8CljtC5vyi-BgR4-sn1IWpXCQ0e8Lru9SE6Em-ufn8D5hgpoVAHAEz" ascii
        $s9 = "yiH_wcltIDp7g0jTGxBEpu3xocXmen0KCm_yk-9Gqrkc2r0wyM-gaLNBZXRc5ZS-3Jb1VJpzZneV-MfKnoW16G76LarUv9dqq1dG" ascii
        $s10 = "n7rxNXgp5eZJPaL3lVxibUOcHDVOGM3NyBwUaq_BepRxBEKZEK24ItyU1w45gDU6uGxfd-7xqeWgHXlfhkLhZSs811ziBCDitqY-" ascii
        $s11 = "mwyVVZ610oDSJ-t-PDtThkkX_F6TH9acyQ7IBGpZYbdEIn7Cne6Tbt0F5eBgdOPlqXlPgvMjmpx8872hLDRnejlwIsm3xdqBFQbQ" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1405952 and 12 of them
}
