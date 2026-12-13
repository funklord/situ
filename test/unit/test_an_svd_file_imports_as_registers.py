"""A CMSIS-SVD device description, imported as registers (26.1266).

One small device using every part of SVD the importer maps: inherited
sizes and access, three spellings of a field's bits, `dim` arrays of
registers and fields, a cluster, a derived peripheral, write-one-to-clear,
read-to-clear and test-and-set, enumerated values, and the things it
cannot say -- each in the fidelity report. Two vendor files, ST's
STM32F103 and Nordic's nRF52, imported and built in all four languages
when this landed; they are not in the tree, being the vendors' files.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from every_schema import ROOT
from situc import svd
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

DEVICE = """<?xml version="1.0" encoding="utf-8"?>
<device schemaVersion="1.3">
  <name>TOY</name>
  <cpu><name>CM4</name><endian>little</endian></cpu>
  <width>32</width>
  <size>32</size>
  <access>read-write</access>
  <resetValue>0x0</resetValue>
  <resetMask>0xFFFFFFFF</resetMask>
  <peripherals>
    <peripheral>
      <name>UART0</name>
      <description>Serial   porté zero</description>
      <baseAddress>0x40001000</baseAddress>
      <registers>
        <register>
          <name>CTRL</name>
          <description>Control</description>
          <addressOffset>0x0</addressOffset>
          <resetValue>0x00000101</resetValue>
          <fields>
            <field><name>EN</name><bitOffset>0</bitOffset><bitWidth>1</bitWidth></field>
            <field><name>MODE</name><bitRange>[3:2]</bitRange>
              <enumeratedValues>
                <enumeratedValue><name>OFF</name><value>0</value></enumeratedValue>
                <enumeratedValue><name>public</name><value>#01</value></enumeratedValue>
                <enumeratedValue><name>ANY</name><value>#1x</value></enumeratedValue>
              </enumeratedValues>
            </field>
            <field><name>end</name><lsb>8</lsb><msb>15</msb></field>
          </fields>
        </register>
        <register>
          <name>STATUS</name>
          <addressOffset>0x4</addressOffset>
          <size>16</size>
          <access>read-only</access>
          <resetMask>0x00FF</resetMask>
          <fields>
            <field><name>RXNE</name><bitOffset>0</bitOffset><bitWidth>1</bitWidth>
              <readAction>clear</readAction></field>
            <field><name>ERR</name><bitOffset>1</bitOffset><bitWidth>1</bitWidth>
              <access>read-write</access>
              <modifiedWriteValues>oneToClear</modifiedWriteValues></field>
            <field><name>SEM</name><bitOffset>2</bitOffset><bitWidth>1</bitWidth>
              <access>read-write</access><readAction>set</readAction></field>
            <field><name>FLIP</name><bitOffset>3</bitOffset><bitWidth>1</bitWidth>
              <access>read-write</access>
              <modifiedWriteValues>oneToToggle</modifiedWriteValues></field>
            <field><name>OVER</name><bitOffset>3</bitOffset><bitWidth>2</bitWidth></field>
          </fields>
        </register>
        <register>
          <dim>3</dim><dimIncrement>4</dimIncrement>
          <name>DATA[%s]</name>
          <addressOffset>0x10</addressOffset>
          <access>write-only</access>
        </register>
        <cluster>
          <name>CH%s</name>
          <dim>2</dim><dimIncrement>0x10</dimIncrement><dimIndex>A,B</dimIndex>
          <addressOffset>0x20</addressOffset>
          <register>
            <name>CFG</name><addressOffset>0x4</addressOffset>
            <fields>
              <field><name>PIN%s</name><dim>2</dim><dimIncrement>4</dimIncrement>
                <bitOffset>0</bitOffset><bitWidth>4</bitWidth></field>
            </fields>
          </register>
        </cluster>
      </registers>
    </peripheral>
    <peripheral derivedFrom="UART0">
      <name>UART1</name>
      <baseAddress>0x40002000</baseAddress>
    </peripheral>
  </peripherals>
</device>
"""


def _imported() -> tuple[svd.Device, str]:
	device = svd.read(DEVICE)
	return device, svd.translate(device, "toy.svd")


def test_every_mapping_lands_where_the_datasheet_says() -> None:
	device, text = _imported()
	schema   = parse_text(text)
	resolved = resolve(schema, solve(schema))
	where = {name: (struct.layout.register.address,
	                {entry.placement.name: (entry.placement.offset_bits,
	                                        entry.placement.size_bits)
	                 for entry in struct.entries})
	         for name, struct in resolved.structs.items()
	         if struct.layout.register is not None}
	address, bits = where["uart0::ctrl"]
	assert address == 0x40001000
	assert bits["en"] == (0, 1) and bits["mode"] == (2, 2)
	# `end` is a word the language keeps.
	assert bits["end_"] == (8, 8)
	assert where["uart0::status"][0] == 0x40001004
	# The array, and the cluster's array, at their own addresses.
	assert [where[f"uart0::data{n}"][0] for n in range(3)] == [
		0x40001010, 0x40001014, 0x40001018]
	assert where["uart0::cha_cfg"][0] == 0x40001024
	assert where["uart0::chb_cfg"][0] == 0x40001034
	assert where["uart0::chb_cfg"][1]["pin1"] == (4, 4)
	# The derived peripheral, at its own base.
	assert where["uart1::ctrl"][0] == 0x40002000


def test_access_modes_and_side_effects_are_situ_s() -> None:
	_, text = _imported()
	assert "\t\tbit rxne [rc];" in text
	assert "\t\tbit err [w1c];" in text
	assert "\t\tbit sem [rw, on_read = set];" in text
	assert "\t\tu32 value [wo];" in text
	assert "\t\twidth        = 16;" in text
	# Bits no field claims are what a datasheet asks of them.
	assert "\t\treserved u12 [preserve];" in text
	# `public` is a C++ keyword: an enumerator may not be one.
	assert "\t\tpublic_ = 0x1," in text
	assert "u2 {" in text and "ctrl_mode_values mode [rw];" in text
	# The description, kept as a comment and in ASCII.
	assert "// Serial port? zero" in text


def test_a_reset_value_reaches_every_language() -> None:
	"""SVD's `resetValue`, inherited from the device where a register says
	none, is the register's `reset` (26.1268): a constant in each backend
	and a line in the document."""
	from situc.codegen.c.emit import generate as generate_c
	from situc.codegen.python.emit import generate as generate_python
	from situc.doc import render

	_, text = _imported()
	assert "\t\treset        = 0x00000101;" in text
	assert "\t\treset        = 0x00000000;" in text.split(
		"register data0")[1].split("}")[0]
	# The 16-bit status register's mask leaves bits undefined: no value.
	assert "reset" not in text.split("register status")[1].split("}")[0]
	schema   = parse_text(text)
	resolved = resolve(schema, solve(schema))
	c_code = str(generate_c(schema, resolved, "toy"))
	assert "_UART0_CTRL_RESET 0x00000101u" in c_code
	python = str(generate_python(schema, resolved, "toy"))
	assert "RESET = 0x101" in python
	assert "reset value 0x00000101" in render(schema, resolved, "toy")


def test_what_cannot_be_said_is_reported() -> None:
	device, _ = _imported()
	report = "\n".join(device.lossy)
	assert "ANY: a value with don't-care bits is left out" in report
	assert ("UART0.STATUS.FLIP: modifiedWriteValues oneToToggle has no "
	        "access mode") in report
	assert "UART0.STATUS.OVER: overlaps FLIP and is left out" in report
	assert ("UART0.STATUS: bits outside resetMask 0xff have no reset value"
	        in report)


def test_the_command_refuses_a_lossy_import_unless_asked(
		tmp_path: Path) -> None:
	(tmp_path / "toy.svd").write_text(DEVICE, encoding="utf-8")
	run = [sys.executable, "-m", "situc.cli", "import-svd",
	       str(tmp_path / "toy.svd"), "-o", str(tmp_path / "toy.situ")]
	refused = subprocess.run(run, cwd=ROOT, capture_output=True, text=True,
	                         timeout=300)
	assert refused.returncode == 1
	assert "refusing to write" in refused.stderr
	assert not (tmp_path / "toy.situ").exists()
	taken = subprocess.run([*run, "--accept-lossy"], cwd=ROOT,
	                       capture_output=True, text=True, timeout=300)
	assert taken.returncode == 0, taken.stderr
	assert "2 peripheral(s), 14 register(s)" in taken.stderr
	built = subprocess.run(
		[sys.executable, "-m", "situc.cli", "build",
		 str(tmp_path / "toy.situ"), "--target", "c", "--out",
		 str(tmp_path / "out")],
		cwd=ROOT, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr


def test_an_export_reads_back_as_the_schema_it_came_from() -> None:
	"""`gen-svd` (26.1269) and `import-svd` are inverse over what both
	can say: the small device, exported and imported again, is the schema
	it was, comments apart -- SVD's descriptions do not survive a schema.
	The two vendor files did the same when this landed, and the exports
	validated against ARM's CMSIS-SVD.xsd."""
	device, text = _imported()
	schema   = parse_text(text)
	resolved = resolve(schema, solve(schema))
	exported, left = svd.export(schema, resolved, "toy")
	assert left == []
	again = svd.read(exported)
	assert again.lossy == []

	def code(source: str) -> list[str]:
		return [line for line in source.splitlines()
		        if line.strip() and not line.lstrip().startswith("//")]

	assert code(svd.translate(again, "toy.svd")) == code(text)


def test_what_svd_cannot_say_is_named_on_the_way_out(tmp_path: Path) -> None:
	run = subprocess.run(
		[sys.executable, "-m", "situc.cli", "gen-svd",
		 str(ROOT / "example" / "register" / "register.situ"),
		 "--out", str(tmp_path)],
		cwd=ROOT, capture_output=True, text=True, timeout=300)
	assert run.returncode == 0, run.stderr
	assert "ctrl_reg.start: on_write = trigger has no SVD word" in run.stderr
	assert "irq_reg.spare: `rsvd` has no SVD access" in run.stderr
	written = (tmp_path / "register.svd").read_text(encoding="ascii")
	assert "<modifiedWriteValues>oneToClear</modifiedWriteValues>" in written
	assert "<readAction>clear</readAction>" in written
	buffer = subprocess.run(
		[sys.executable, "-m", "situc.cli", "gen-svd",
		 str(ROOT / "example" / "udp" / "udp.situ")],
		cwd=ROOT, capture_output=True, text=True, timeout=300)
	assert buffer.returncode == 1
	assert "has no register with an address" in buffer.stderr


def test_a_register_s_own_terms_are_named_on_the_way_out() -> None:
	"""`no_rmw`, a bus narrower than the register and reserved bits held
	at a policy have no SVD word, and were dropped without one (26.1462):
	imported back, the register could be read-modify-written, and its
	reserved bits held nothing. `volatile` is not named -- it is implicit
	under `target mmio` -- nor a `[preserve]` run, which is what a gap
	says."""
	text = ("target mmio;\nendian little;\nbit_order lsb_first;\n"
	        "register r @ 0x0 {\n\twidth = 64;\n\taccess_width = 32;\n"
	        "\tvolatile;\n\tno_rmw;\n\tu8 a [rw];\n"
	        "\treserved u8 [must_be_one];\n\treserved u8 [preserve];\n"
	        "\treserved u8 [must_be_zero];\n\tu32 b [rw];\n}\n")
	schema   = parse_text(text)
	resolved = resolve(schema, solve(schema))
	_, left = svd.export(schema, resolved, "dev")
	assert left == [
		"dev.r: `no_rmw` has no SVD word, so a reader may "
		"read-modify-write it",
		"dev.r: a 64-bit register accessed 32 bits at a time; SVD's "
		"`size` says only the first",
		"dev.r: reserved bits 0xff00ff00 held at 0xff00; SVD's gaps "
		"hold no value",
	]
