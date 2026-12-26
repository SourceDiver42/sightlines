rule Sightlines_dotnet_typelib_guid_ecc25d95_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-ecc25d95"
        date = "2026-12-10"
        campaign = "dotnet_typelib_guid-ecc25d95"
        family = ""
        hash = "3b150443fbb196446479367dc44888488045ae8eef9b872406656cf33ace2556"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-ecc25d95.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "$770aae78-f26f-4dba-a829-253c83d1b387" ascii
        $s1 = "$29038f61-3839-4626-91fd-086879011a05" ascii
        $s2 = "DedicatedSystemMemory" ascii
        $s3 = "DedicatedVideoMemory" ascii
        $s4 = "CreateDXGIFactory1" ascii
        $s5 = "DXGI_ADAPTER_DESC1" ascii
        $s6 = "SharedSystemMemory" ascii
        $s7 = "EnumAdapters1" ascii
        $s8 = "IDXGIAdapter1" ascii
        $s9 = "IDXGIFactory1" ascii
        $s10 = "ObjectQuery" ascii
        $s11 = "DeviceId" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1237104 and 12 of them
}
