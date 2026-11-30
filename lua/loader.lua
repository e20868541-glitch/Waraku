--[[
    Waraku Hub — loader with key system
    loadstring(game:HttpGet("{{PUBLIC_URL}}/loader.lua"))()

    Key and HWID are sent only inside POST request bodies, never in a URL, and a
    script is fetched in two steps: a single-use token is requested, then spent
    for the code. Scripts never sit at a public URL; every served copy carries a
    license tag. This header and all comments are stripped from the served copy.
]]

local API      = "{{PUBLIC_URL}}"
local DISCORD  = "{{DISCORD_URL}}"
local KEY_FILE = "WarakuHub/key.txt"

local Players      = game:GetService("Players")
local HttpService  = game:GetService("HttpService")
local TweenService = game:GetService("TweenService")
local CoreGui      = game:GetService("CoreGui")

local httpRequest = (syn and syn.request) or (http and http.request) or http_request or request
local setClip     = setclipboard or toclipboard or (Clipboard and Clipboard.set)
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

local function httpJson(method, url, payload)
    local body = payload and HttpService:JSONEncode(payload) or nil
    if httpRequest then
        local ok, res = pcall(httpRequest, {
            Url = url,
            Method = method,
            Headers = { ["Content-Type"] = "application/json" },
            Body = body,
        })
        if ok and res and res.Body then return res.Body end
    end
    if method == "GET" then
        local ok, b = pcall(game.HttpGet, game, url)
        return ok and b or nil
    end
    local ok, b = pcall(function()
        return HttpService:PostAsync(url, body or "", Enum.HttpContentType.ApplicationJson)
    end)
    return ok and b or nil
end

local function decode(body)
    if type(body) ~= "string" then return nil end
    local ok, data = pcall(HttpService.JSONDecode, HttpService, body)
    if ok and type(data) == "table" then return data end
    return nil
end

local function validate(key, hwid)
    local data = decode(httpJson("POST", API .. "/api/v1/key/validate", { key = key, hwid = hwid }))
    if not data then return false, "Can't reach the key server" end
    return data.valid == true, data.message or data.status, data
end

local function saveKey(k)
    if not hasFs then return end
    pcall(function()
        if not isfolder("WarakuHub") then makefolder("WarakuHub") end
        writefile(KEY_FILE, k)
    end)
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

local function launchHub(key, info)
    getgenv().WarakuHub = { key = key, expiresAt = info and info.expiresAt }
    local hwid = getHwid()
    local ch = decode(httpJson("POST", API .. "/api/v1/script/challenge", { key = key, hwid = hwid, place = tostring(game.PlaceId) }))
    if not ch then return notify("Can't reach the script server.") end
    if type(ch.token) ~= "string" then return notify(ch.message or "Script is not available.") end
    local body = httpJson("POST", API .. "/api/v1/script", { token = ch.token })
    if type(body) ~= "string" then return notify("Can't reach the script server.") end
    local status, rest = body:match("^%-%-WARAKU:(%u+)%s?([^\n]*)")
    if status ~= "OK" then return notify(rest ~= "" and rest or "Script is not available.") end
    local fn, err = loadstring(body)
    if not fn then return notify("Script failed to compile: " .. tostring(err)) end
    task.spawn(fn)
end

local HWID = getHwid()
local LINK = API .. "/getkey?hwid=" .. urlEncode(HWID)

local saved = loadSavedKey()
if saved and saved ~= "" then
    local ok, _, data = validate(saved, HWID)
    if ok then return launchHub(saved, data) end
end

-- ── key window ────────────────────────────────────────────────────────
local C = {
    bg     = Color3.fromRGB(20, 21, 24),
    panel  = Color3.fromRGB(29, 31, 35),
    line   = Color3.fromRGB(46, 49, 54),
    text   = Color3.fromRGB(242, 242, 238),
    muted  = Color3.fromRGB(138, 141, 147),
    danger = Color3.fromRGB(229, 72, 77),
}

local gui = Instance.new("ScreenGui")
gui.Name = "WarakuKey"
gui.ResetOnSpawn = false
gui.ZIndexBehavior = Enum.ZIndexBehavior.Sibling
local okParent = pcall(function() gui.Parent = (gethui and gethui()) or CoreGui end)
if not okParent then gui.Parent = Players.LocalPlayer:WaitForChild("PlayerGui") end

local function corner(o, r) local c = Instance.new("UICorner"); c.CornerRadius = UDim.new(0, r); c.Parent = o end
local function stroke(o) local s = Instance.new("UIStroke"); s.Color = C.line; s.Thickness = 1; s.Parent = o end
local function label(parent, text, size, color, y, h)
    local l = Instance.new("TextLabel")
    l.BackgroundTransparency = 1
    l.Font = Enum.Font.GothamMedium
    l.Text = text
    l.TextSize = size
    l.TextColor3 = color
    l.TextXAlignment = Enum.TextXAlignment.Left
    l.TextWrapped = true
    l.Size = UDim2.new(1, -40, 0, h)
    l.Position = UDim2.new(0, 20, 0, y)
    l.Parent = parent
    return l
end
local function button(parent, text, primary, x, y, w)
    local b = Instance.new("TextButton")
    b.AutoButtonColor = false
    b.Font = Enum.Font.GothamBold
    b.Text = text
    b.TextSize = 14
    b.Size = UDim2.new(w, -25, 0, 40)
    b.Position = UDim2.new(x, x == 0 and 20 or 5, 0, y)
    b.BackgroundColor3 = primary and C.text or C.panel
    b.TextColor3 = primary and C.bg or C.text
    corner(b, 10)
    if not primary then stroke(b) end
    b.Parent = parent
    return b
end

local win = Instance.new("Frame")
win.Size = UDim2.fromOffset(400, 286)
win.Position = UDim2.new(0.5, -200, 0.5, -130)
win.BackgroundColor3 = C.bg
win.Active = true
win.Draggable = true
corner(win, 14); stroke(win)
win.Parent = gui

local title = label(win, "和楽  Waraku Hub", 20, C.text, 18, 26)
title.Font = Enum.Font.GothamBold
label(win, "Get a free key on our site. It works for 24 hours on this device.", 13, C.muted, 48, 34)

local close = Instance.new("TextButton")
close.Text = "×"; close.Font = Enum.Font.Gotham; close.TextSize = 22
close.TextColor3 = C.muted; close.BackgroundTransparency = 1
close.Size = UDim2.fromOffset(32, 32); close.Position = UDim2.new(1, -44, 0, 14)
close.Parent = win
close.MouseButton1Click:Connect(function() gui:Destroy() end)

local box = Instance.new("TextBox")
box.PlaceholderText = "WARAKU-XXXX-XXXX-XXXX-XXXX"
box.Text = ""
box.ClearTextOnFocus = false
box.Font = Enum.Font.Code
box.TextSize = 14
box.TextColor3 = C.text
box.PlaceholderColor3 = C.muted
box.BackgroundColor3 = C.panel
box.Size = UDim2.new(1, -40, 0, 42)
box.Position = UDim2.new(0, 20, 0, 96)
corner(box, 10); stroke(box)
box.Parent = win

local copyBtn  = button(win, "Copy key link", false, 0, 150, 0.5)
local checkBtn = button(win, "Check key", true, 0.5, 150, 0.5)
local discBtn  = button(win, "Copy Discord invite", false, 0, 198, 1)
discBtn.Size = UDim2.new(1, -40, 0, 34)
discBtn.TextSize = 13

local status = label(win, "", 13, C.muted, 242, 30)

local function setStatus(t, isError)
    status.Text = t
    status.TextColor3 = isError and C.danger or C.muted
end

copyBtn.MouseButton1Click:Connect(function()
    if setClip then
        setClip(LINK)
        setStatus("Link copied. Open it in your browser.")
    else
        setStatus(LINK)
    end
end)

discBtn.MouseButton1Click:Connect(function()
    if setClip then setClip(DISCORD); setStatus("Discord invite copied.") end
end)

local checking = false
checkBtn.MouseButton1Click:Connect(function()
    if checking then return end
    local key = box.Text:gsub("%s", ""):upper()
    if key == "" then return setStatus("Paste your key first.", true) end
    checking = true
    setStatus("Checking…")
    local ok, msg, data = validate(key, HWID)
    checking = false
    if ok then
        saveKey(key)
        setStatus("Key accepted. Loading…")
        TweenService:Create(win, TweenInfo.new(0.25), { BackgroundTransparency = 1 }):Play()
        task.wait(0.3)
        gui:Destroy()
        launchHub(key, data)
    else
        setStatus(msg or "Key is not valid.", true)
    end
end)
