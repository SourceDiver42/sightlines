rule Sightlines_contacted_5fa79856_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-5fa79856"
        date = "2026-12-23"
        campaign = "contacted-5fa79856"
        family = ""
        hash = "0705b7504c1bffb15129b83185e81eb33590eb128951a8b1387e423dc9915892"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-5fa79856.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "ZEghay5sXT4tcmspdTRWdHVjUzE8OkZLY3QsXy8mSzFCTS5DVURvcnVbZExTPGprRUxeNTRTO2xpcSIuMCZCQ0Y1IyQwXClnRG83" wide
        $s1 = "IDAgb2JqCjw8Ci9QYWdlTW9kZSAvVXNlTm9uZSAvUGFnZXMgNyAwIFIgL1R5cGUgL0NhdGFsb2cKPj4KZW5kb2JqCjYgMCBvYmoK" wide
        $s2 = "OUdaSWMxM1BxI2hFIlJrQzZbKUZldSlNSC8qXSJrVGY0OWg8KEFgI2ZfcDBuIz4zdV0kXSVCXjhYPmckRm5sKjYzOUlVKUw7OFRy" wide
        $s3 = "VG5XbTsrMmJLV0BjMzU+VyNyLztpVUkyQmg/QWxHLTw6TlcpPV1hZE5mOytOT2BQKmwpMXQpbEBqISxvJ2QmN0FKY2YiRSYyKlBW" wide
        $s4 = "XEYqTFgvaitYYDdvS1srNklYZlU3TCVfTVhUP288NEJUPm4+L3J1bTRtdHVWZjxFNDM4aF9iXEU/KF8iaC9RY19xSHJ0XGdaRTw4" wide
        $s5 = "aXRsZSAoXChhbm9ueW1vdXNcKSkgL1RyYXBwZWQgL0ZhbHNlCj4+CmVuZG9iago3IDAgb2JqCjw8Ci9Db3VudCAxIC9LaWRzIFsg" wide
        $s6 = "YkAlZ1ZWYzdyLzljRmA3S2tuakpcQ0NIUWNZN0hATjgsVlpTP3VtIiZTWHJeclFPXU5XRyhZSkdccEReby4+XGxoWScqXEZWdWQ5" wide
        $s7 = "ZGlnZXN0IChvcGVuc291cmNlKQoKL0luZm8gNiAwIFIKL1Jvb3QgNSAwIFIKL1NpemUgOQo+PgpzdGFydHhyZWYKMTg2MQolJUVP" wide
        $s8 = "ZklNKFlPQk9UTi1jUGZaOCc4MSlYYS5eSmNgYlNcJltZRUAkXFhMOSskbkxwJlwzSCFqXSJLT1xMOiFCWztXTmE8U01dYCVoV0Q0" wide
        $s9 = "Y29kZSBdIC9MZW5ndGggODQwCj4+CnN0cmVhbQpHYXNJZmJCQkAvJkRkNDZBc3FjdVdZWWAmbl1AUWosQjQ/QlpLWGk4J3E1b3VQ" wide
        $s10 = "JVBERi0xLjQKJZOMi54gUmVwb3J0TGFiIEdlbmVyYXRlZCBQREYgZG9jdW1lbnQgKG9wZW5zb3VyY2UpCjEgMCBvYmoKPDwKL0Yx" wide
        $s11 = "TjJST1A6XiNrLV5dR3A4TDdtbi09ZkI8OXVyXHI3biIrPS88MTpmKDJ1JVgwPEpAW0otVkorNjgrVldrXjk/bzVrWVE8LjBUTnEn" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
