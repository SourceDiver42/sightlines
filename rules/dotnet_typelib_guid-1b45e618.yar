rule Sightlines_dotnet_typelib_guid_1b45e618_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-1b45e618"
        date = "2026-11-29"
        campaign = "dotnet_typelib_guid-1b45e618"
        family = ""
        hash = "a104634cbecbfb5aa3f8dc6003e15939e867d88ebc9fcfebd16a43e4bd44f43d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-1b45e618.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "QfV0QBxEUFJlCNwGbhR3culGIvRHIz5WanVmQgAXd0V2UgUmcvZWZCBib1JHIlJGIsxWa3BSZyVGSgMHZuFWbt92QgsjCN0lbvlG" wide
        $s1 = "for /F \"tokens=1,2,3 delims= \" %%A in ('reg query \"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\RecoveryEnv" wide
        $s2 = "gCNoQDi4EUWBncvdkI9UWbh50Y2NFdy9GaTpQDi4EUWBncvdkI9UWbh5UZjlmdyV2UK0QXzdmbpJHdTtlCNoQDiICIsISJy9mcyV" wide
        $s3 = "O0oQDdNnclNXVsxWQu9Wa0NWZTR3clREdz5WS0NXdDtlCNoQDG9CIlhXZuAHdz12Yg0USvACbsl2arNXY0pQDF5USM9FROFUTN90" wide
        $s4 = "UsxWY0NnbJVGbpZ2byBlIgwiIFhVRuIzMSdUTNNEXzhGdhBFIwBXQc52bpNnclZFduVmcyV3QcN3dvRmbpdFX0Z2bz9mcjlWTcVk" wide
        $s5 = "lGdjV2U0NXZER3culEdzV3Q942bpRXYulGdzVGRt9GdzV3QK0QXsxWY0NnbJRHb1FmZlR0WK0gCNUjLy0jROlEZlNmbhZHZBpQDk" wide
        $s6 = "UBdFVG90UiACLi0ETLhkIK0QXu9Wa0NWZTRUSEx0XyV2UVxGbBtlCNoQD3ACLu9Wa0NWZTRUSEx0XyV2UVxGbB1TMwATO0wCMwAT" wide
        $s7 = "NEc1RXZTVmcQ5WdStlCNoQDu9Wa0NWZTNHZuFWbt92QwVHdlNVZyBlb1JVPzRmbh1WbvNEc1RXZTVmcQ5WdSpQDzJXZzVFbsFkbv" wide
        $s8 = "icKeyToken=cc7b13ffcd2ddd51|System.Buffers.dll|2F410A0396BC148ED533AD49B6415FB58DD4D641|20856" ascii
        $s9 = "blicKeyToken=e279aa5131008a41|NAudio.WinForms.dll|E9E87EC6227BC9D8A971D2AA687DCD4E392A8D43|33792" ascii
        $s10 = "\"(PlayerExeLaunchTime|BrowserTrackerId|UserId|Username|DisplayName|CountryCode)\"\\s*:\\s*\"([^\"]*)\"" wide
        $s11 = "JClient.Shit.Packaged.Forms.Games.MineSweeper+<>c+<<ExecuteAction>b__42_0>d" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5892096 and 12 of them
}
