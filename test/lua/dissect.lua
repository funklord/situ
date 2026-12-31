-- Run a generated dissector against real bytes, without Wireshark.
--
-- `situc gen-dissector` emits Lua for Wireshark's plugin API, and for a long
-- time nothing in this repository executed a line of it: the tests read the
-- text and checked that the numbers in it were the layout's. That is worth
-- having and is not the same as running it, and project.md said so plainly --
-- one semantic dependency was named as riding on the difference.
--
-- What a dissector needs from Wireshark is small: a protocol object, field
-- descriptors, a byte range that can be sliced and read, and a tree to add
-- fields to. All of it is stubbed below, which is enough to load a generated
-- dissector, run it over a buffer and report what it *showed*. What this
-- cannot check is that Wireshark accepts the plugin; what it can check is
-- that the dissection is right, which is the half that produces wrong answers
-- rather than an error message.
--
--     lua5.4 test/lua/dissect.lua <dissector.lua> <proto> <hex bytes>
--
-- One row per field the dissector added, in the order it added them:
--
--     abbreviation <TAB> offset <TAB> length <TAB> value
--
-- Offsets are absolute in the buffer handed in, including inside a sub-tvb a
-- nested dissector was called with. Wireshark numbers those from the start of
-- the sub-range; absolute is what makes a row comparable with the layout the
-- accessors were generated from, which is the thing being checked.

local rows    = {}
local experts = {}
local protos  = {}
local by_struct = {}

-- -- the byte range -------------------------------------------------------

local Range = {}
Range.__index = Range

local function range(buffer, base, offset, length)
	return setmetatable({ buffer = buffer, base = base,
	                      offset = offset, length = length }, Range)
end

function Range:len()
	return self.length
end

--- Big-endian, which is what `Tvb:uint()` is in Wireshark. The generated code
--- calls `add_le` for little-endian fields rather than reading them itself.
function Range:uint()
	local value = 0
	for i = 0, self.length - 1 do
		value = value * 256 + self.buffer:byte(self.offset + i + 1)
	end
	return value
end

function Range:le_uint()
	local value = 0
	for i = self.length - 1, 0, -1 do
		value = value * 256 + self.buffer:byte(self.offset + i + 1)
	end
	return value
end

--- Signed, and the 64-bit forms, which `situ_time` reads a field's
--- number through (26.1165). Wireshark's 64-bit forms hand back an
--- `Int64` or a `UInt64`, whose `tonumber` is the Lua number; a table
--- holding that one method is what the generated code asks of them.
local function signed(value, length)
	local limit = 2 ^ (8 * length)
	if value >= limit / 2 then
		return value - limit
	end
	return value
end

local function wide(value)
	return { tonumber = function() return value end }
end

function Range:int()
	return signed(self:uint(), self.length)
end

function Range:le_int()
	return signed(self:le_uint(), self.length)
end

function Range:uint64()
	return wide(self:uint())
end

function Range:le_uint64()
	return wide(self:le_uint())
end

function Range:int64()
	return wide(signed(self:uint(), self.length))
end

function Range:le_int64()
	return wide(signed(self:le_uint(), self.length))
end

--- A float's own value, of 4 bytes or 8, as Wireshark reads one.
function Range:float()
	return (string.unpack(self.length == 4 and ">f" or ">d", self:bytes()))
end

function Range:le_float()
	return (string.unpack(self.length == 4 and "<f" or "<d", self:bytes()))
end

function Range:bytes()
	return self.buffer:sub(self.offset + 1, self.offset + self.length)
end

--- The range's bytes as a Lua string, which is Wireshark's `TvbRange:raw()`
--- -- byte for byte, where `string()` stops at a zero. A `when` comparing
--- two byte runs (26.1128) and a `unique` key (26.1170) read through it,
--- and the stub had none, so neither had ever run here.
function Range:raw()
	return self.buffer:sub(self.offset + 1, self.offset + self.length)
end

--- The range as text, which is what Wireshark's `TvbRange:string()` gives.
--- A schema whose numbers are written as digits reads them through this and
--- `tonumber`, because `uint()` over eight ASCII characters is a number
--- nobody wrote -- and above four bytes Wireshark refuses it outright. The
--- stub had no `string`, so the first schema to use one died here rather than
--- in the dissector (26.42).
function Range:string()
	return self.buffer:sub(self.offset + 1, self.offset + self.length)
end

--- A sub-tvb over this range. The absolute base travels with it, so a field
--- a nested dissector adds is reported where it is in the original buffer.
function Range:tvb()
	local Tvb = getmetatable(self).Tvb
	return Tvb(self.buffer:sub(self.offset + 1, self.offset + self.length),
	           self.base + self.offset)
end

-- -- the tvb --------------------------------------------------------------

local function Tvb(buffer, base)
	local self = {}

	local function slice(offset, length)
		if offset == nil then
			return range(buffer, base, 0, #buffer)
		end
		-- `tvb(offset)` is the range from `offset` to the end, and so is a
		-- negative length: Wireshark's API, and what a generated dissector
		-- writes for a `[remaining]` member. The stub implemented only the
		-- two-argument form, so `subtree:add(f.payload, tvb(at))` -- correct
		-- Lua against the real API -- died here on `offset + nil`. Five
		-- dissectors could not be executed at all, and the reason was this
		-- file rather than any of them (26.35).
		if length == nil or length < 0 then
			length = #buffer - offset
		end
		if offset + length > #buffer then
			error(("tvb(%d, %d) runs past the %d bytes there are")
				:format(offset, length, #buffer), 2)
		end
		return range(buffer, base, offset, length)
	end

	return setmetatable(self, {
		__call  = function(_, offset, length) return slice(offset, length) end,
		-- `offset` is where this tvb starts in the one it was cut from,
		-- as Wireshark's `Tvb:offset()` answers: what a checksum over the
		-- whole message reaches it by (26.1050).
		__index = { len = function() return #buffer end,
		            offset = function() return base end },
		Tvb     = Tvb,
	})
end

-- Range:tvb() reaches the constructor through the metatable, which is set
-- above per tvb; this makes it reachable from a range made by any of them.
getmetatable(range("", 0, 0, 0)).Tvb = Tvb

-- -- ByteArray ------------------------------------------------------------

--- Wireshark's ByteArray, as far as a join uses it (26.1620): appended to
--- from a range's bytes -- a string here, a ByteArray there -- and made a
--- tvb of its own, a data source whose offsets start again at 0.
ByteArray = {}
ByteArray.__index = ByteArray

function ByteArray.new()
	return setmetatable({ data = "" }, ByteArray)
end

function ByteArray:append(more)
	self.data = self.data .. (type(more) == "table" and more.data or more)
end

function ByteArray:len()
	return #self.data
end

function ByteArray:tvb(name)
	local made = Tvb(self.data, 0)
	return setmetatable({}, { __index = { range = function()
		return made() end, len = function() return #self.data end } })
end

-- -- the tree -------------------------------------------------------------

--- What Wireshark displays for a field: the masked bits, shifted down, and
--- the sign applied where the field was declared a signed one.
---
--- The width the sign extends from is the field's own -- the mask's bit count
--- where there is a mask, the range's bytes where there is not. That is
--- Wireshark's rule and it is situ's: `edges.trim` is `i5`, and the generated
--- C reads `situ_sign_extend(situ_bits_get_msb(view.base, 0u, 5u), 5u)`.
---
--- This stub read every range with `uint()`, so a signed member's row carried
--- an unsigned number, and the walker differential held all fifteen of them
--- out on the ground that the difference belonged to the stub rather than to
--- the dissector. It did -- and a stub that can be made faithful is a worse
--- reason to exclude an answer than to include it (26.210).
---
--- `value - (top << 1)` needs no case for a 64-bit field: the shift leaves
--- zero, and `uint()` has already wrapped to Lua's two's-complement integer,
--- which is the answer. `image`'s four `i64` members read through it.
local function display(field, value, bits)
	if field.mask then
		value = value & field.mask
		local mask = field.mask
		while mask & 1 == 0 do
			value = value >> 1
			mask  = mask >> 1
		end
		bits = 0
		while mask ~= 0 do
			bits = bits + 1
			mask = mask >> 1
		end
	end

	if field.kind == "int" then
		local top = 1 << (bits - 1)
		if value & top ~= 0 then
			value = value - (top << 1)
		end
	end
	return tostring(value)
end

local function shown(field, item)
	if field.kind == "bytes" then
		return (item:bytes():gsub(".", function (byte)
			return string.format("%02x", byte:byte())
		end))
	end
	-- A string field's bytes, hex like any other span.
	--
	-- Wireshark SHOWS the text, and this column is not a display: it is the
	-- evidence a test compares, so it has to be comparable and it has to
	-- survive being read back. Rendering the text was tried and is wrong in
	-- both ways -- a fuzzed span is not valid UTF-8, and the harness's own
	-- output stopped parsing at the first byte over 0x7f.
	--
	-- What matters is that it no longer falls through to `item:uint()`. A
	-- radix number's digits and a token set's arm are text, and both came
	-- back as a DECIMAL NUMBER -- for cpio's eight-digit fields, through a
	-- call Wireshark refuses outright above four bytes. The stub had met
	-- `bytes` and integers and reproduced those; this is the half it had
	-- not seen.
	if field.kind == "string" then
		return (item:bytes():gsub(".", function (byte)
			return string.format("%02x", byte:byte())
		end))
	end
	return display(field, item:uint(), item.length * 8)
end

local Tree = {}
Tree.__index = Tree

local function tree()
	return setmetatable({}, Tree)
end

function Tree:add(field, item, value)
	-- `tree:add(proto, tvb())` opens the protocol's own subtree and shows no
	-- field of its own. Only a ProtoField is a row.
	--
	-- A value handed with the range is what Wireshark shows instead of the
	-- range's bytes: a varint's decoded number (26.941), which the bytes
	-- are not. The real API checks its type, as `UInt64` below says.
	--
	-- And a value with NO range, which the real API takes too: a generated
	-- item -- a named value its fields assemble (26.1060), a conversation's
	-- other frame -- covers no bytes, so it is a row at 0 of length 0.
	if field.abbr ~= nil and item ~= nil and type(item) ~= "table"
			or field.abbr ~= nil and type(item) == "table"
			and item.offset == nil then
		local text = item
		if math.type(item) == "float" and item == math.floor(item) then
			text = math.tointeger(item)
		end
		rows[#rows + 1] = ("%s\t%d\t%d\t%s"):format(
			field.abbr, 0, 0, tostring(text))
		return tree()
	end
	if field.abbr ~= nil and item ~= nil then
		local text = value ~= nil and tostring(value) or shown(field, item)
		rows[#rows + 1] = ("%s\t%d\t%d\t%s"):format(
			field.abbr, item.base + item.offset, item.length, text)
	end
	return tree()
end

--- A generated item is marked so in Wireshark's tree and is otherwise a row
--- like any other; the mark changes nothing a test compares.
function Tree:set_generated()
	return self
end

--- Text appended to a row's label -- what time a field holds (26.1165) --
--- changes no value a test compares.
function Tree:append_text(text)
	return self
end

--- No mask arm of its own: `display` has one, and no schema in the tree hands
--- `add_le` a masked field. Nine signed ones reach it, which is why it shares
--- the sign rather than restating it.
--- Wireshark's expert info: a severity and a sentence attached to the packet
--- rather than to a byte range, which is what `when` generates (0051). Kept in
--- its own list rather than among the field rows, because a row is a thing the
--- dissector SHOWED at an offset and this is a thing it SAID about the whole
--- message -- and because the differential against the walker compares rows.
Tree.add_proto_expert_info = function(self, held)
	experts[#experts + 1] = ("expert\t%s\t%s\t%s"):format(
		held.abbr, held.severity, held.text)
	return self
end

--- The same said of a byte range, which Wireshark highlights: where no arm
--- takes a discriminant, over its bytes (26.1735). Listed as the other is,
--- since what is checked is what was said.
Tree.add_tvb_expert_info = function(self, held, item)
	return Tree.add_proto_expert_info(self, held)
end

Tree.add_le = function(self, field, item)
	if field.abbr ~= nil and item ~= nil then
		rows[#rows + 1] = ("%s\t%d\t%d\t%s"):format(
			field.abbr, item.base + item.offset, item.length,
			display(field, item:le_uint(), item.length * 8))
	end
	return tree()
end

-- -- the globals a generated dissector reaches for -------------------------

function Proto(name, description)
	local self = { name = name, description = description, fields = {},
	               prefs = {} }
	protos[name] = self
	-- A caller names the struct, and `Proto` is scoped by the schema as well,
	-- as Wireshark needs (26.900). Apart from `protos`, which is what
	-- `Dissector.get` reads, so a wrong name there still fails here.
	local struct = description:match("^[^.]*%.(.-) %(situ%)$")
	if struct ~= nil then
		by_struct[struct] = self
	end
	return self
end

--- A dissector preference: a per-dissector setting a person fills in, which
--- is how a `[stream]` argument reaches a dissector (0050). Here it is just
--- its default, overridable through a `name=value` argument, because what
--- the generated code has to get right is WHICH preference it reads and not
--- how Wireshark's dialog stores one.
Pref = {
	uint = function (label, default, description)
		return default
	end,
}

base = { DEC = "DEC", HEX = "HEX", OCT = "OCT" }

local function field(kind)
	return function (abbr, name, display, values, mask)
		return { kind = kind, abbr = abbr, name = name,
		         display = display, values = values, mask = mask }
	end
end

ProtoField = {
	bytes = field("bytes"), string = field("string"), none = field("none"),
	-- A conversation's "request in frame" (26.95): Wireshark has it, and a
	-- schema with a relation failed here on its first line of fields.
	framenum = field("framenum"),
}

expert = {
	group    = { MALFORMED = "MALFORMED", PROTOCOL = "PROTOCOL",
	             CHECKSUM = "CHECKSUM", UNDECODED = "UNDECODED" },
	severity = { ERROR = "ERROR", WARN = "WARN", NOTE = "NOTE",
	             CHAT = "CHAT" },
}

ProtoExpert = {
	new = function (abbr, text, group, severity)
		return { abbr = abbr, text = text, group = group,
		         severity = severity }
	end,
}
for _, width in ipairs({ 8, 16, 24, 32, 64 }) do
	ProtoField["uint" .. width] = field("uint")
	ProtoField["int"  .. width] = field("int")
end

--- Wireshark's signed 64-bit value, from its low and high words: the two's
--- complement integer they spell.
function Int64(low, high)
	local value = math.tointeger(low) + math.tointeger(high or 0) * 4294967296
	return setmetatable({ value = value }, {
		__tostring = function (self) return tostring(self.value) end,
	})
end

--- Wireshark's 64-bit value, from its low and high words. Wireshark refuses
--- a plain number for a `uint64` field -- "userdata expected, got number" --
--- so the generated code builds one, and this stands in for it with the
--- integer the two words spell, printed unsigned as Wireshark prints it.
---
--- And its arithmetic, which a named value is computed in (26.1112): the
--- API's operators and methods over Lua 5.4's integers, which wrap modulo
--- 2^64 as Wireshark's C does. Comparison and division are UNSIGNED, as
--- Wireshark's are; Lua's own are signed, so they are written out here.
local u64 = {}

local function wrap(value)
	return setmetatable({ value = value }, u64)
end

local function held(x)
	if getmetatable(x) == u64 then
		return x.value
	end
	return math.tointeger(x)
end

local function udiv(a, b)
	-- Unsigned 64-bit division with Lua's signed integers.
	if b < 0 then
		return math.ult(a, b) and 0 or 1
	end
	if a >= 0 then
		return a // b
	end
	local q = ((a >> 1) // b) << 1
	local r = a - q * b
	if not math.ult(r, b) then
		q = q + 1
	end
	return q
end

u64.__index = {
	lower    = function (self) return self.value & 0xFFFFFFFF end,
	higher   = function (self) return (self.value >> 32) & 0xFFFFFFFF end,
	tonumber = function (self)
		local v = self.value
		if v >= 0 then return v + 0.0 end
		return (v >> 1) * 2.0 + (v & 1)
	end,
	band   = function (self, other) return wrap(self.value & held(other)) end,
	bor    = function (self, other) return wrap(self.value | held(other)) end,
	bxor   = function (self, other) return wrap(self.value ~ held(other)) end,
	bnot   = function (self) return wrap(~self.value) end,
	lshift = function (self, n) return wrap(self.value << math.tointeger(n)) end,
	rshift = function (self, n) return wrap(self.value >> math.tointeger(n)) end,
}
u64.__add = function (a, b) return wrap(held(a) + held(b)) end
u64.__sub = function (a, b) return wrap(held(a) - held(b)) end
u64.__mul = function (a, b) return wrap(held(a) * held(b)) end
u64.__div = function (a, b)
	assert(held(b) ~= 0, "divide by zero")
	return wrap(udiv(held(a), held(b)))
end
u64.__mod = function (a, b)
	local x, y = held(a), held(b)
	assert(y ~= 0, "divide by zero")
	return wrap(x - udiv(x, y) * y)
end
u64.__eq = function (a, b) return held(a) == held(b) end
u64.__lt = function (a, b) return math.ult(held(a), held(b)) end
u64.__le = function (a, b) return not math.ult(held(b), held(a)) end
u64.__tostring = function (self)
	local value = self.value
	if value >= 0 then
		return tostring(value)
	end
	-- Unsigned past 2^63: halve, take the tens, and put the last
	-- digit back, as Lua has no unsigned format of its own.
	local tens = (value >> 1) // 5
	return tostring(tens) .. tostring(value - tens * 10)
end

function UInt64(low, high)
	return wrap(math.tointeger(low) + math.tointeger(high or 0) * 4294967296)
end

Dissector = {
	get = function (name)
		local held = protos[name]
		if held == nil then
			error("no dissector registered for " .. name, 2)
		end
		return { call = function (_, tvb, pinfo, into)
			return held.dissector(tvb, pinfo, into)
		end }
	end,
}

DissectorTable = { get = function () return { add = function () end } end }

-- -- the run ---------------------------------------------------------------

local path, proto, hex, pref = ...
if path == nil or proto == nil or hex == nil then
	io.stderr:write("usage: dissect.lua <dissector.lua> <proto> <hex>"
	                .. " [name=value]\n")
	os.exit(2)
end

local buffer = (hex:gsub("%x%x", function (pair)
	return string.char(tonumber(pair, 16))
end))

local chunk, why = loadfile(path)
if chunk == nil then
	io.stderr:write(why .. "\n")
	os.exit(1)
end
chunk()

if by_struct[proto] == nil then
	io.stderr:write(("no `%s` in %s\n"):format(proto, path))
	os.exit(1)
end

-- A preference the caller sets, applied after the chunk has run so it
-- overrides the default the generated file assigned. What is being checked
-- is that the dissector READS the preference rather than the capture.
-- Several, separated by commas: PNG's interlaced data takes three.
if pref ~= nil then
	for one in pref:gmatch("[^,]+") do
		local name, value = one:match("^([%w_]+)=(%d+)$")
		if name == nil then
			io.stderr:write(("not a preference: %s\n"):format(one))
			os.exit(2)
		end
		by_struct[proto].prefs[name] = tonumber(value)
	end
end

local pinfo = { cols = {} }
local read  = by_struct[proto].dissector(Tvb(buffer, 0), pinfo, tree())

print(("consumed\t%d"):format(read))
for _, row in ipairs(rows) do
	-- The abbrev without Wireshark's namespace, since a reader compares it
	-- with the schema's `struct.member` (26.900).
	print((row:gsub("^situ%.", "")))
end

-- After the fields, and marked, because a reader of this output splits a row
-- into four and every field abbreviation carries a dot -- `struct.member` --
-- so a bare `expert` in the first column cannot be one.
for _, said in ipairs(experts) do
	print(said)
end
