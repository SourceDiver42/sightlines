rule Sightlines_imphash_e511fe13_darkcorerat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-e511fe13"
        date = "2026-11-30"
        campaign = "imphash-e511fe13"
        family = "darkcorerat"
        hash = "1fff63f44f2289eab2fb52e09f96f93eff5de5794ba9a4557aa0fc7bd0ef8ea3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-e511fe13.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "$s=[string]$env:DC_ELEV_STUB;if(-not $s){exit 1};$arg=[string]$env:DC_ELEV_ARGS;if($s -match '\\.(cmd" wide
        $s1 = "if(-not('CDIPWEP'-as[type])){$_eAn=New-Object Reflection.AssemblyName('_EUEBK');$_eAb=[AppDomain]::C" wide
        $s2 = "  catch{$w.WriteLine('[powershell b64 decode failed]'); $w.WriteLine('::__DCPS_META__::cwd=;ok=0');$" ascii
        $s3 = "32],[uint32])) $true;}$oAUKD={param($file,$argStr);if([string]::IsNullOrEmpty($file)){return 1};$__d" wide
        $s4 = "q [string]){$_pb=$_di.DefineParameter($__pi+1,'None',$null);$_pb.SetCustomAttribute((New-Object Refl" wide
        $s5 = "  try{$script=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($l.Substring(5)))}" ascii
        $s6 = "e;$global:CDIPWEP_DIid=& $_eMkDel ('CDIPWEP_D3') ([int]) ([type[]]@([string],[IntPtr])) $true;$globa" wide
        $s7 = "dt.CreateType()};$_eTb=$_eDm.DefineType('CDIPWEP',[Reflection.TypeAttributes]'Public,Class');$_eMA=[" wide
        $s8 = ",[uint32]) ) $false;$global:CDIPWEP_DCoUn=& $_eMkDel ('CDIPWEP_D1') ([void]) $null $false;$global:CD" wide
        $s9 = "oid]$_eTb.CreateType();$global:CDIPWEP_DCoInit=& $_eMkDel ('CDIPWEP_D0') ([int]) ([type[]]@([IntPtr]" wide
        $s10 = "$null;try{$__dir=[IO.Path]::GetDirectoryName($file)}catch{};if($null -eq $argStr){$argStr=''};$__hr=" wide
        $s11 = "ForFunctionPointer([CDIPWEP]::GetProcAddress($__ole,$n),$t)};$__coInit=& $__gp 'CoInitializeEx' $glo" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1262592 and 12 of them
}
