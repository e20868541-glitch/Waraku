--[[
    Waraku Hub — loader with key system
    loadstring(game:HttpGet("{{PUBLIC_URL}}/loader.lua"))()

    Flow:
      1. Build a stable HWID for this device.
      2. Try the saved key (WarakuHub/key.txt) against /api/v1/key/validate.
      3. Otherwise show the key window: "Copy link" puts
         {{PUBLIC_URL}}/getkey#hwid=<HWID> on the clipboard.
      4. A valid key loads the script for this game from
         /api/v1/script (key + HWID + PlaceId). Scripts never sit at a
         public URL, and every served copy carries a license tag.
]]

local API        = "{{PUBLIC_URL}}"
local DISCORD    = "{{DISCORD_URL}}"
local KEY_FILE   = "WarakuHub/key.txt"

local Players      = game:GetService("Players")
local HttpService  = game:GetService("HttpService")

-- ── executor compatibility ────────────────────────────────────────────
local httpRequest = (syn and syn.request) or (http and http.request) or http_request or request
local hasFs       = typeof(writefile) == "function" and typeof(readfile) == "function" and typeof(isfile) == "function"

local function getHwid()
    local ok, id = pcall(function()
        if typeof(gethwid) == "function" then return gethwid() end
        return game:GetService("RbxAnalyticsService"):GetClientId()
    end)
    if ok and id and #tostring(id) >= 8 then
        return (tostring(id):gsub("[^%w%-_%.:{}]", ""))
    end
    return "uid-" .. tostring(Players.LocalPlayer.UserId) .. "-fallback"
end

local function urlEncode(s)
    return (tostring(s):gsub("[^%w%-_%.~]", function(c) return string.format("%%%02X", string.byte(c)) end))
end

local function postJson(path, data)
    local options = {
        Url = API .. path, Method = "POST",
        Headers = { ["Content-Type"] = "application/json" },
        Body = HttpService:JSONEncode(data),
    }
    if httpRequest then
        local ok, res = pcall(httpRequest, options)
        if ok and res then return res.Body end
    end
    local ok, res = pcall(HttpService.RequestAsync, HttpService, options)
    return ok and res and res.Body or nil
end

local function validate(key, hwid)
    local body = postJson("/api/v1/key/validate", { key = key, hwid = hwid })
    if not body then return false, "Can't reach the key server" end
    local ok, data = pcall(HttpService.JSONDecode, HttpService, body)
    if not ok or type(data) ~= "table" then return false, "Bad server response" end
    return data.valid == true, data.message or data.status, data
end

local function loadSavedKey()
    if not hasFs then return nil end
    local ok, k = pcall(function() return isfile(KEY_FILE) and readfile(KEY_FILE) or nil end)
    return ok and k or nil
end

local function notify(text)
    pcall(function()
        game:GetService("StarterGui"):SetCore("SendNotification", { Title = "Waraku Hub", Text = text, Duration = 8 })
    end)
    warn("[Waraku Hub] " .. text)
end

local function buildLucideIcons()
-- WARAKU_ICONS_BODY
end

local function buildZeninUi(WarakuBundledIcons)
-- ZENIN_UI_BODY
end

local appearance = {
-- WARAKU_UI_APPEARANCE
}

local function applyAppearance(options)
    local result = table.clone(type(options) == "table" and options or {})
    for name, value in pairs(appearance) do result[name] = value end
    return result
end

local zenin
local function getZeninUi()
    if not zenin then
        zenin = buildZeninUi(buildLucideIcons())
        if next(appearance) then
            local createWindow = zenin.CreateWindow
            local function createStyledWindow(first, second)
                local options = first
                if first == zenin then options = second end
                return createWindow(applyAppearance(options))
            end
            zenin.CreateWindow, zenin.Window, zenin.new = createStyledWindow, createStyledWindow, createStyledWindow
        end
    end
    return zenin
end

local function decodeJson(body)
    if type(body) ~= "string" then return nil end
    local ok, data = pcall(HttpService.JSONDecode, HttpService, body)
    if ok and type(data) == "table" then return data end
end

local function getImageAsset(name, data)
    local import = getcustomasset or getsynasset
    if type(import) ~= "function" or type(writefile) ~= "function"
        or type(makefolder) ~= "function" or type(isfolder) ~= "function" then return nil end
    if type(data) ~= "string" or data:sub(1, 8) ~= "\137PNG\r\n\26\n" then return nil end
    local path = "Waraku/runtime-assets"
    local ok, asset = pcall(function()
        if not isfolder("Waraku") then makefolder("Waraku") end
        if not isfolder(path) then makefolder(path) end
        local file = path .. "/" .. name
        writefile(file, data)
        return import(file)
    end)
    if ok and type(asset) == "string" and asset ~= "" then return asset end
end

local HWID = getHwid()
local function launchHub(key, expiresAt)
    local requestedAt = os.clock()
    local body = postJson("/api/v1/script", { key = key, hwid = HWID, place = tostring(game.PlaceId), protocol = 2 })
    if type(body) ~= "string" then return notify("Can't reach the script server.") end
    local status, message = body:match("^%-%-WARAKU:(%u+) *([^\n]*)")
    if status ~= "OK" then return notify(message and message ~= "" and message or "Script is not available.") end
    local token, ttl = body:match("^%-%-WARAKU:OK\n%-%-WARAKU:SESSION ([%w_.-]+) (%d+)\n")
    ttl = tonumber(ttl)
    if not ttl or ttl <= 0 or ttl > 40000 then return notify("The server did not authorize this session.") end

    local deadline = requestedAt + ttl / 1000
    local running, onStop = true, nil
    local runtime = {}
    local function stop(reason)
        if not running then return end
        running = false
        if onStop then pcall(onStop) end
        if reason then notify(reason) end
    end
    function runtime.isActive()
        return running and os.clock() < deadline
    end
    function runtime.onStop(callback)
        if not runtime.isActive() then callback(); return end
        onStop = callback
    end
    function runtime.close()
        running = false
        onStop = nil
    end
    local function fetchAsset(name)
        if not runtime.isActive() or type(name) ~= "string"
            or not name:match("^[a-z0-9][a-z0-9_-]*%.[a-z]+$") then return nil end
        local data = postJson("/api/v1/assets/" .. name, { token = token, hwid = HWID })
        if runtime.isActive() then return data end
    end
    function runtime.image(name)
        return getImageAsset(name, fetchAsset(name))
    end

    local fn, err = loadstring(body)
    if not fn then return notify("Script failed to compile: " .. tostring(err)) end
    if not runtime.isActive() then return stop("Session expired before launch.") end

    task.spawn(function()
        while running do
            task.wait(0.5)
            if running and not runtime.isActive() then stop("Server session expired.") end
        end
    end)
    task.spawn(function()
        while running do
            task.wait(10)
            if not running then return end
            local started = os.clock()
            local session = decodeJson(postJson("/api/v1/session", { token = token, hwid = HWID }))
            if not running then return end
            local remaining = session and tonumber(session.ttl)
            if not runtime.isActive() or not (session and session.ok and type(session.token) == "string"
                and remaining and remaining > 0 and remaining <= 40000 and os.clock() < started + remaining / 1000) then
                return stop("Lost contact with the server, or the session was revoked.")
            end
            token, deadline = session.token, started + remaining / 1000
        end
    end)

    getgenv().WarakuHub = { expiresAt = expiresAt, discord = DISCORD }
    local ok, runError = pcall(fn, getZeninUi(), fetchAsset, runtime)
    if not ok then stop("Waraku failed to start: " .. tostring(runError)) end
end

local bootstrap = decodeJson(postJson("/api/v1/bootstrap", {}))
if not (bootstrap and bootstrap.ok and bootstrap.protocol == 2) then
    return notify("Waraku server is unavailable.")
end

local LINK = API .. "/getkey#hwid=" .. urlEncode(HWID)

-- Saved key still valid → skip the UI.
local saved = loadSavedKey()
if saved and saved ~= "" then
    local ok, _, data = validate(saved, HWID)
    if ok then return launchHub(saved, data and data.expiresAt) end
end

local ui = getZeninUi()
local accepted, info = ui.KeySystem({
    Title = "Waraku Hub",
    Link = LINK,
    Folder = "WarakuHub",
    FileName = "zenin-key.txt",
    SaveKey = true,
    StripSpaces = true,
    Normalize = function(key) return key:upper() end,
    MaxLength = 64,
    MaxAttempts = 5,
    Cooldown = 30,
    Verify = function(key)
        local ok, message, data = validate(key, HWID)
        if not ok then return false, message end
        local expires = data and tonumber(data.expiresAt)
        return true, expires and math.floor(expires / 1000)
    end,
}, applyAppearance({ GuiName = "WarakuHub", Theme = "Dark", Accent = Color3.fromRGB(255, 255, 255) }))
if accepted and info then launchHub(info.Key, info.Expires and info.Expires * 1000) end
