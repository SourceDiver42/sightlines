rule Sightlines_dotnet_typelib_guid_c9c6cb51_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-c9c6cb51"
        date = "2026-12-09"
        campaign = "dotnet_typelib_guid-c9c6cb51"
        family = ""
        hash = "a7aa8e9b8f223aeec0b132d90732019b67a1a72409e0e1216ac97d0e694936df"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-c9c6cb51.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "ZShopLinh2026.Forms.frmHoadon+HarvestPlan+<>c__DisplayClass2_0+<<Collect>g__ColumnBytes|0>d" ascii
        $s1 = "select ChiTietHD.MaHang,TenMH,Size,MauSac,DonGia,ChiTietHD.SL,(ChiTietHD.SL*DonGia) From (Hang join " wide
        $s2 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s3 = "Select NgayLap,ChiTietHD.MaHD,ChiTietHD.MaHang,DonGia,ChiTietHD.SL,(ChiTietHD.SL * DonGia) FROM ((Ho" wide
        $s4 = "ShopLinh2026.Forms.frmAddChiTietHang.resources" ascii
        $s5 = "select ChiTietPN.MaMH,TenMH,LoaiMH,DonGia,SL,(DonGia*SL) as Total from MatHang join ChiTietPN on Mat" wide
        $s6 = "Insert into NhanVien(MaNV,TenNV,NgaySinh,GioiTinh,DiaChi,HocVan,SDT) VALUES(N'" wide
        $s7 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s8 = "Data Source=(LocalDB)\\MSSQLLocalDB;AttachDbFilename=" wide
        $s9 = "ShopLinh2026.Forms.frmUpdateHang.resources" ascii
        $s10 = "ShopLinh2026.Forms.frmUpdateNhacungcap.resources" ascii
        $s11 = "ShopLinh2026.Forms.frmUpdateMathang.resources" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1763328 and 12 of them
}
