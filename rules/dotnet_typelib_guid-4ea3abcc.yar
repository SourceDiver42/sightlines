rule Sightlines_dotnet_typelib_guid_4ea3abcc_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-4ea3abcc"
        date = "2026-12-22"
        campaign = "dotnet_typelib_guid-4ea3abcc"
        family = ""
        hash = "136d02556afa7775d4dcf3f86d6c3f57e80bc9243a1ab6e071ccefb35953a29b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-4ea3abcc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "ZEghay5sXT4tcmspdTRWdHVjUzE8OkZLY3QsXy8mSzFCTS5DVURvcnVbZExTPGprRUxeNTRTO2xpcSIuMCZCQ0Y1IyQwXClnRG83" wide
        $s1 = "IDAgb2JqCjw8Ci9QYWdlTW9kZSAvVXNlTm9uZSAvUGFnZXMgNyAwIFIgL1R5cGUgL0NhdGFsb2cKPj4KZW5kb2JqCjYgMCBvYmoK" wide
        $s2 = "OUdaSWMxM1BxI2hFIlJrQzZbKUZldSlNSC8qXSJrVGY0OWg8KEFgI2ZfcDBuIz4zdV0kXSVCXjhYPmckRm5sKjYzOUlVKUw7OFRy" wide
        $s3 = "VG5XbTsrMmJLV0BjMzU+VyNyLztpVUkyQmg/QWxHLTw6TlcpPV1hZE5mOytOT2BQKmwpMXQpbEBqISxvJ2QmN0FKY2YiRSYyKlBW" wide
        $s4 = "XEYqTFgvaitYYDdvS1srNklYZlU3TCVfTVhUP288NEJUPm4+L3J1bTRtdHVWZjxFNDM4aF9iXEU/KF8iaC9RY19xSHJ0XGdaRTw4" wide
        $s5 = "CVj4RLAy8lIpjiAoOkT1Uqoo/0V/zx09LEKxQK16tkV/ywF8HEn5W7FtoRZ+wlM7Kkb+UrdruhE10g8g" wide
        $s6 = "aXRsZSAoXChhbm9ueW1vdXNcKSkgL1RyYXBwZWQgL0ZhbHNlCj4+CmVuZG9iago3IDAgb2JqCjw8Ci9Db3VudCAxIC9LaWRzIFsg" wide
        $s7 = "YkAlZ1ZWYzdyLzljRmA3S2tuakpcQ0NIUWNZN0hATjgsVlpTP3VtIiZTWHJeclFPXU5XRyhZSkdccEReby4+XGxoWScqXEZWdWQ5" wide
        $s8 = "Dkb9UuRYsxFyyx0oKkS8G+RKtwNuwBdxb1//U+RKuwl/yhIoKkSxQLF6tgB1jh41OwrQcpcl4FAtjgU5PVnyX6h9txZoyx8oYVbt" wide
        $s9 = "ZGlnZXN0IChvcGVuc291cmNlKQoKL0luZm8gNiAwIFIKL1Jvb3QgNSAwIFIKL1NpemUgOQo+PgpzdGFydHhyZWYKMTg2MQolJUVP" wide
        $s10 = "C0vlUq1tvEV2xwd8K0/jF4FmthB1yVNyKkTyF6phsQ1vjh8zKlnyX6Fm8hB1ylMyJkn5Q+R9vwd+wBYyIU//Gbh0rg==" wide
        $s11 = "ZklNKFlPQk9UTi1jUGZaOCc4MSlYYS5eSmNgYlNcJltZRUAkXFhMOSskbkxwJlwzSCFqXSJLT1xMOiFCWztXTmE8U01dYCVoV0Q0" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 3 of them
}
