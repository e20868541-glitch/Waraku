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

local function buildZeninUi()
-- ZENIN_UI_BODY
end

local zenin
local function getZeninUi()
    if not zenin then zenin = buildZeninUi() end
    return zenin
end

local HWID = getHwid()
local function launchHub(key, expiresAt)
    getgenv().WarakuHub = { expiresAt = expiresAt, discord = DISCORD }
    local access = { key = key, hwid = HWID, place = tostring(game.PlaceId) }
    local body = postJson("/api/v1/script", access)
    if type(body) ~= "string" then return notify("Can't reach the script server.") end
    local status, rest = body:match("^%-%-WARAKU:(%u+)%s?([^\n]*)")
    if status ~= "OK" then return notify(rest and rest ~= "" and rest or "Script is not available.") end
    local fn, err = loadstring(body)
    if not fn then return notify("Script failed to compile: " .. tostring(err)) end
    local function fetchAsset(name)
        if type(name) ~= "string" or not name:match("^[a-z0-9][a-z0-9_-]*%.[a-z]+$") then return nil end
        return postJson("/api/v1/assets/" .. name, access)
    end
    task.spawn(fn, getZeninUi(), fetchAsset)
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
}, { GuiName = "WarakuHub", Theme = "Dark" })
if accepted and info then launchHub(info.Key, info.Expires and info.Expires * 1000) end
