rule Sightlines_dotnet_typelib_guid_b5878c5d_venomrat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-b5878c5d"
        date = "2026-12-20"
        campaign = "dotnet_typelib_guid-b5878c5d"
        family = "venomrat"
        hash = "10102a03f78417f80f563e615ac7f1b8fbba2422ebda557f68d6263ad06dbd86"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-b5878c5d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "[Microsoft.Win32.TaskScheduler.TaskService]::RunComHandlerAction([GUID]('{0:D}'), '{1}'); " wide
        $s1 = "$script+=';iex((gp Registry::HKEY_Users\\S-1-5-21*\\Volatile* ToggleDefender -ea 0)[0].ToggleDefender)" ascii
        $s2 = "^\\[Reflection.Assembly\\]::LoadFile\\('(?:[^']*)'\\); \\[Microsoft.Win32.TaskScheduler.TaskService\\]::Ru" wide
        $s3 = "ublicKeyToken=db937bc2d44ff139uSystem.Drawing.Design.UITypeEditor, System.Drawing, Version=2.0.0.0, " ascii
        $s4 = "Software\\Microsoft\\Windows Messaging Subsystem\\Profiles\\9375CFF0413111d3B88A00104B2A6676" wide
        $s5 = "'@ -Force -ea 0; iex((gp Registry::HKEY_Users\\S-1-5-21*\\Volatile* ToggleDefender -ea 0)[0].ToggleDef" ascii
        $s6 = "  $A=[AppDomain]::CurrentDomain.\"Def`ineDynamicAssembly\"(1,1).\"Def`ineDynamicModule\"(1);$D=@();0..5|" ascii
        $s7 = "  $S=[String]; $9=$D[0].\"Def`inePInvokeMethod\"('CreateProcess',\"kernel`32\",8214,1,$I,@($S,$S,$I,$I,$" ascii
        $s8 = "sp 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\UX Configuration' Notification_Suppress 1 -Ty" ascii
        $s9 = "  $9=$T[0].\"Get`Method\"('CreateProcess').Invoke($null,@($null,$cmd,0,0,0,$window,0,$null,($T4-as $D[" ascii
        $s10 = "sp 'HKLM:\\SOFTWARE\\Microsoft\\Windows Defender\\UX Configuration' Notification_Suppress 1 -Type Dword " ascii
        $s11 = "  'TrustedInstaller','lsass'|%{if(!$pn){net1 start $_ 2>&1 >$null;$pn=[Diagnostics.Process]::GetProc" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 6813696 and 12 of them
}
