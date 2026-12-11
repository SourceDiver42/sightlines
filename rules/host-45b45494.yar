rule Sightlines_host_45b45494_needlehdrat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-45b45494"
        date = "2026-12-10"
        campaign = "host-45b45494"
        family = "needlehdrat"
        hash = "018d030a01579bfa3b42992d18b775f0881c5a410a6e5a871e89fa95a7f64121"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-45b45494.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "SELECT p.url,p.title,COUNT(*) FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id GROUP BY" ascii
        $s1 = "SELECT key,substr(CAST(value AS TEXT),1,260) FROM ItemTable WHERE key LIKE '%auth%' OR key LIKE '%se" ascii
        $s2 = "SELECT fieldname,value FROM moz_formhistory WHERE lower(fieldname) LIKE '%cvv%' OR lower(fieldname) " ascii
        $s3 = "sqlcipher4:kdf_iter=256000,hmac=HMAC_SHA512,page=4096" ascii
        $s4 = "SELECT account_id,substr(value,1,4000) FROM credentials LIMIT 10" ascii
        $s5 = "CoInitializeSecurity(%s) hr=%08lX (SEC_E_OK?=%d)" ascii
        $s6 = " $b=Aw ($d.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])" ascii
        $s7 = "powershell -w h -ep bypass -c \"(Get-FileHash -Algorithm SHA256 -Path '%s').Hash | Out-File -Encoding" wide
        $s8 = "[Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics.Imaging,ContentType=WindowsRuntime]|Out-Nul" ascii
        $s9 = " $d=Aw ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($st)) ([Windows.Graphics.Imaging.Bitma" ascii
        $s10 = " $f=Aw ([Windows.Storage.StorageFile]::GetFileFromPathAsync($p)) ([Windows.Storage.StorageFile])" ascii
        $s11 = "skkill /F /IM AdobeUpdateService.exe >nul 2>&1 & schtasks /Delete /TN \"\\Adobe\\Acrobat\\UpdateRepair\" " ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 31456352 and 12 of them
}
