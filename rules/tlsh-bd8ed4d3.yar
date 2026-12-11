rule Sightlines_tlsh_bd8ed4d3_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-bd8ed4d3"
        date = "2026-12-08"
        campaign = "tlsh-bd8ed4d3"
        family = ""
        hash = "00024e027c0adb7e8f290c1dcc53a65f2549b938b0983a0658f3bb6c16c5946a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-bd8ed4d3.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "    \"- bare-env macOS proof: env -u HOMEBREW_PREFIX -u PKG_CONFIG_PATH.\"," ascii
        $s1 = "local CORS_HEADERS = { \"Content-Type\", \"Mcp-Session-Id\", \"Last-Event-ID\", \"MCP-Protocol-Version\" }" ascii
        $s2 = "for origin in (getenv(\"CORS_ORIGINS\") or \"\"):gmatch(\"[^,]+\") do" ascii
        $s3 = "-- (spec 2024-11-05), on the Lunet framework. Transport plumbing adapted" ascii
        $s4 = "    local version = os.getenv(\"LUNET_VERSION\") or \"v0.21.6\"" ascii
        $s5 = "local STREAMABLE_HTTP_VERSION = \"2025-03-26\"" ascii
        $s6 = "local EMPTY_OBJECT = setmetatable({}, { __jsontype = \"object\" })" ascii
        $s7 = "--   LUNET_VERSION     - runtime loader version (default v0.21.6)" ascii
        $s8 = "        socket.write(client, http.response(400, {}, jsonrpc_error(nil, -32600, \"Invalid Request: emp" ascii
        $s9 = "        respond_json(400, jsonrpc_error(nil, -32600, \"Invalid Request: empty body\"))" ascii
        $s10 = "    local bad = first.schemaPath:match(\"^/properties/(%w+)/type$\")" ascii
        $s11 = "        socket.write(client, http.response(400, {}, jsonrpc_error(nil, -32600, \"Invalid Request\"), c" ascii
    condition:
        filesize < 1048576 and 12 of them
}
