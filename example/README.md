# Examples

One directory per protocol, so each can grow generated code, hex vectors and a
build alongside its schema as the phases land.

Each schema is annotated with what it demonstrates and what it costs. They are
meant to be read in roughly this order.

Type names here are snake_case, which is a house style and not a rule: the
compiler reads no casing at all, and a schema may use snake_case, PascalCase or
a mix. What it does check is that two constructs never generate the same C
identifier -- a property of flattening a path, not of how either name is spelled
(`doc/decision/0013-identifier-conventions.md`).

## Buildable now

| Example | Demonstrates |
|---|---|
| [ethernet](ethernet/) | The control case. Every capability at its strongest value but `canonical`, which an open EtherType gives up. |
| [pcap](pcap/) | A capture file whose byte order the first four bytes state, and every record after the header in it: `record` takes the header's magic as an argument, `parameter magic order [stream]` with `[endian = from(order)]`, because a marker governs only its own struct. The vectors are a capture text2pcap wrote and editcap cut to a 40-byte snapshot, so two records keep fewer bytes than they had. |
| [gitidx](gitidx/) | git's pack index, version 2: object names a reader finds by binary search, so `[ascending = sha1]` holds them each above the one before and `validate` refuses an index that is not, where a wrong one leaves objects unfound. The large-offset table runs to two fixed trailers and its size is stored nowhere: `max(remaining, 40) / 8 - 5`. The vectors are an index git wrote, and `git show-index` reads the same nine objects back. |
| [udp](udp/) | The smallest header with a length field pointing at a payload it does not describe -- and the payload, which costs nothing because nothing follows it. |
| [icmp](icmp/) | A field whose meaning depends on an earlier one -- a variant whose arms are all four bytes, so it costs nothing -- and a checksum that covers its own bytes. `[self_as = 0]` is RFC 1071 said in the schema; `test/generated/test_icmp.c` computes it and compares against a number the kernel wrote. |
| [arp](arp/) | A generic format pinned into a static one with `[must_eq]`, and the same packet unpinned beside it: two capability maps for one format, which is what pinning a length buys, in one file. |
| [tcp](tcp/) | Dense bit packing where every group closes on a byte boundary. |
| [ipv4](ipv4/) | The same, where one field does not: `u13` forces `[allow_straddle]`. Also a checksum covering a span the data decides -- the options -- and what covering everything costs a router that rewrites `time_to_live` on every hop. |
| [icmpv6](icmpv6/) | Neighbour discovery: options that state their length in units of eight bytes, a length of zero refused and a DNS servers option of even length too, which is CVE-2020-16898. What Linux and dnsmasq wrote on a link of their own, read as tshark reads it. |
| [jpeg](jpeg/) | Marker segments framed by lengths that count themselves: a frame header whose components fill its length, a Huffman table holding as many values as its sixteen counts add up to and no more than 256, and the scan's coded data to the end of image. Files Pillow and ImageMagick wrote, read as `identify` and libjpeg read them. |
| [gif](gif/) | Images in blocks to a trailer, each image's pixels in sub-blocks to one of length zero: the colour tables sized by their screen and image, the LZW code size held to what a twelve-bit decoder holds, and an image beyond its screen warned of. Files Pillow and ImageMagick wrote, read as `identify` reads them. |
| [ext4](ext4/) | The superblock and the group descriptors after it: a table placed where the block size puts it and as long as a division says, held to the checks the kernel makes before it mounts. Images mke2fs wrote, read as dumpe2fs reads them. |
| [squashfs](squashfs/) | Squashfs 4.0, of live discs, snaps and routers: the superblock and its tables' places, metadata blocks that say by a bit whether they are compressed, and what they hold: fourteen kinds of inode, a file's blocks counted by dividing its size, and directories in runs. Every path as unsquashfs lists it. |
| [fat](fat/) | The FAT12 and FAT16 volume to its root directory, and FAT32's boot and FSInfo sectors: an allocation table of twelve-bit entries, two to three bytes, the second of each pair starting mid-byte, read `bit_order lsb_first`; times and dates as bit fields across a little-endian word; and a table whose kind no field states, switched on a cluster count the volume computes from five fields of its boot sector. Volumes mtools wrote, read back as `minfo`, `mdir` and `mshowfat` read them. |
| [bgp](bgp/) | The messages of a BGP-4 session: an UPDATE's routes, each a prefix whose length counts bits and whose bytes are that many rounded up; path attributes whose length is one byte or two by a flag of the byte before; and the announced routes, whose length no field states and which are what the message leaves after two regions. An AS number is two octets or four as the session's OPENs settled, handed down as an argument through five structs, `session` and `old_session`. Checked against tshark. |
| [zstd](zstd/) | A `.zst` file's frames, down to a compressed block's sections and its Huffman streams: header numbers of none, one, two, four or eight bytes, the width worked out of flag bits and handed to them as an argument; a `while` run of three-byte little-endian block words ended by a bit, whose size is a repeat count for one kind of block; literals under a header whose layout a `peek` of its low four bits chooses; and a fourth stream and sequences that are what their region leaves. Frames zstd wrote, held to libzstd's reading and, for a block's literals and sequences, to its encoder's own count. |
| [gpt](gpt/) | The partition table: a header stating where its entries are, how many, and the range they may use, each held to it as the kernel holds them, and its CRC over itself. Tables sfdisk and sgdisk wrote, read back as `sfdisk --json` reads them. |
| [dhcp](dhcp/) | Options that each say their length and have one type, held to it: an exchange two clients had with dnsmasq, read as tshark reads it. |
| [dns](dns/) | Sub-byte enums, and an honest boundary where the format stops being a layout. |
| [ntp](ntp/) | A format designed with alignment in mind, and where `repr` starts to matter. |
| [bmp](bmp/) | Little endian, and the canonical misaligned layout. |
| [tga](tga/) | Truevision TGA: an image whose bytes are the product of a width, a height and a depth, or as many run-length packets as add up to it, and version 2's extension found from the footer. Pixels as Pillow reads them. |
| [gitdelta](gitdelta/) | A git delta: an object told as stretches of another one, each offset and length in as many bytes as flags say are there, ending where what the instructions make adds up to the object. |
| [msgpack](msgpack/) | A MessagePack value and the values it holds: a kind chosen by a range of its first byte, `case 0xa0 .. 0xbf:`, which is its length as well, and arrays and maps of values to sixty-four deep. |
| [pes](pes/) | Six optional groups, each gated by its flag, written as one builder taking one arm value per group. Real packets from ffmpeg as vectors. |
| [rtp](rtp/) | A padding count in the last byte of the packet: a value read from the frame's end, and a payload that is the frame less what it says follows. |
| [tls](tls/) | A ClientHello from the record to its extensions: a length in bytes over records that each state their own size, framed by `[holds]`, and each extension's body a variant on its kind. Two relations across messages three walks deep: a ServerHello's key share in a group the client offered, and a TLS 1.2 ServerKeyExchange signed with an algorithm it listed (CVE-2026-25832, CVE-2026-25834). Hellos and handshakes OpenSSL wrote, checked against tshark. |
| [mqtt5](mqtt5/) | MQTT 5.0: a list of optional values typed by their identifier, and a rule set for each packet saying which it may hold and how often. Packets paho wrote, their properties as tshark lists them, and every property tried in every packet against paho's table. |
| [ssh](ssh/) | SSH's binary packet before and after keys: a rule across a seal, the encrypted padding length held to the clear packet length when the packet is opened, and KEXINIT's ten name-lists held to a grammar. OpenSSH's greeting, read as tshark reads it. |
| [radiotap](radiotap/) | Two dozen optional fields behind one `present` word, each aligned from the header with `[align = n]`, in one builder where a builder per combination would be 2^24. Vectors laid out from the specification and read back by tshark. |
| [telemetry](telemetry/) | A protocol under design, with its capability budget written in as requirements. |
| [tiff](tiff/) | `endian_marker`: byte order resolved at parse time, and why it costs nothing on the offset axis. The first directory too, placed by `ifd_offset` and handed the header's byte order as an argument, which no marker of its own could give it. |
| [elf](elf/) | A header naming where its tables are and how many entries each holds, the tables placed `at` those offsets and handed the counts as arguments: the shape of ELF, ZIP, PE and GPT. An executable and an object file `ld` and `as` wrote, read back by readelf. |
| [zip](zip/) | A format read from its end: the 22-byte end record states where the central directory is and how many entries it holds, and the directory is placed there and handed the count. Archives Info-ZIP wrote, read back by CPython's `zipfile`. |
| [isobmff](isobmff/) | MP4's box: a length with two escapes, a 64-bit size and "to the end of the file", as a variant over the length itself. A file FFmpeg wrote, and the escapes written from ISO/IEC 14496-12 and read back by ffprobe. |
| [ogg](ogg/) | The page under Opus and Vorbis: a body sized by the sum of a lacing table, `sum(lacing)`, whose values below 255 mark packet ends. FFmpeg's Opus file, read back by mutagen. |
| [pe](pe/) | A 64-bit Windows executable's headers: the PE header wherever the DOS header says it starts, the optional header framed by its stated size with a counted directory table, the section table after it, `.pdata`'s functions with their unwind info, and the base relocation blocks. LLVM's linker wrote the vectors; MinGW's file is read back by its objdump. |
| [kafka](kafka/) | Kafka's record batches, as a broker keeps them and a client sends them: big-endian numbers outside, zigzag varints inside, a length of -1 for a key that is not there, and a CRC32C over what the count and the records are both in. Batches read as tshark reads them in a produce request. |
| [stun](stun/) | STUN, by which a host behind a NAT learns its own address and WebRTC tries a path, with ICE's and TURN's attributes: a method in three pieces about its class, addresses XORed with the cookie and the transaction, and a CRC of everything before it. RFC 5769's messages to the value, and others as tshark reads them. |
| [opentype](opentype/) | OpenType and TrueType fonts, ISO/IEC 14496-22: a directory placing each table by its four-byte tag, and inside them offsets counted from the file, the table, the subtable or the string storage, down to a ligature's glyphs. A font fontTools built, read back by fontTools, as are 2911 installed ones. |
| [cff](cff/) | The outlines in most OpenType fonts and PDFs, Adobe's Compact Font Format: offsets in as many bytes as the byte before says, `number u32 value[size]`, operands told apart by which thresholds their first byte has reached, and charsets whose ranges end when every glyph has a name. The note's own example font, and 168 installed ones read as fontTools reads them. |
| [dex](dex/) | An Android program's classes, as the phone loads them: tables the header places, and a class whose data, code and lines each stand somewhere else in the file, reached by offsets from its first byte. Exception handlers counted by a signed number, as many as it is from zero and one more where it is not positive. A class d8 built, and an app of 5.3 MB read as `dexdump` prints it. |
| [classfile](classfile/) | Java's class file, whose first length is no number of entries: the constant pool is counted in slots, of which a long or a double takes two, so its run ends where a sum does. Fields, methods and attributes behind it, each attribute's bytes the caller's to read by its name. Classes javac wrote, read as `javap -v` reads them, constant by constant. |
| [tzif](tzif/) | RFC 9636's compiled time zone: everything twice, in 32-bit times and from version 2 in 64, each half under six counts of its own, and a footer held to POSIX's TZ grammar. Zones zic compiled, read back by CPython's zoneinfo. |
| [gettext](gettext/) | GNU gettext's `.mo`: written in the byte order of the machine that made it, with every table and string where an offset says, and revision 1's strings in pieces about a name such as `PRIu64`. msgfmt's catalogues, read back by CPython's gettext. |
| [mpegts](mpegts/) | The broadcast and HLS transport stream: a 188-byte packet whose two control bits choose payload, an adaptation field, or both, each arm exactly 184 bytes so a stream can be indexed. FFmpeg's mux, read back by tshark. |
| [pcapng](pcapng/) | Wireshark's capture file: every block states its length at both ends, held equal by a `when`, and an Enhanced Packet Block hands its options what its length leaves. editcap's conversion of a classic capture, read back by tshark. |
| [xz](xz/) | What most of a Debian package is packed in: blocks that follow each other until a byte that would begin one is zero, `before "\x00"`, a check whose width a nibble of the first header chose, filters and sizes a header has or has not, and LZMA2's chunks, whose lengths are all that says where a block's data ends. xz 5.8's and CPython's files, each block where `xz --list` puts it. |
| [gzip](gzip/) | RFC 1952's member: flag bits that choose an extra field, two zero-terminated strings and a header CRC, and a trailer read from the end around a deflate stream with no length of its own. GNU gzip's and CPython's members, one with every flag written from the RFC, and gzip inflating what situ places. |
| [http2](http2/) | RFC 9113's frame: flags that choose what wraps the payload, PADDED and PRIORITY, passed down as arguments and each layer handing the next what is left. curl's client side of a connection and two frames written from the RFC, read back by tshark. |
| [websocket](websocket/) | RFC 6455's frame: a seven-bit length that shares its byte with the mask flag and escapes to 16 and 64 bits, read as a `websocket` marked integer. Frames the Python `websockets` library serialized, and the 64-bit form oracled against its parser. |
| [message](message/) | Islands of staticness inside a dynamic frame, and the views that reach them. project.md example 5.2. |
| [protobuf](protobuf/) | The language's hardest conformance test: the worst case on every axis, and five independent causes of non-canonicity. project.md section 9.7. |
| [dbus](dbus/) | D-Bus's message in the byte order its first byte names, two structs down too: fields at multiples of eight, names held to the specification's grammars, and rules over the list of fields, so that a call has a path and an answer says what it answers. Read as GLib reads it, and what it refuses libdbus refuses. |
| [h264](h264/) | H.264's byte stream: units that end where the next start code is, which a stuffing code keeps out of them, `coded` and `[holds]`, and messages whose types and sizes are bytes that add up, `encoding = lacing`. x264's streams, read as ffmpeg's `trace_headers` prints them. |
| [lz4](lz4/) | LZ4's frame and the sequences in its blocks, which have no header: a length of four bits that runs on into bytes that add up, another behind the literals it counts, and a last sequence only the block's end ends. Frames liblz4 wrote, put together again from what situ reads. |
| [openpgp](openpgp/) | OpenPGP's packets, keys and signatures as gpg writes them: a kind and a length in two forms told apart by a bit, each assembled into one named value, numbers counted in bits, and subpackets held to the bytes a signature gives them. `gpg --list-packets` is asked the same. |
| [postgres](postgres/) | PostgreSQL's protocol 3, both directions: a length that counts itself and not the letter before it, letters that mean one thing from each side, and NULL as a length of -1, told from an empty string by `switch (length < 0)`. libpq reads the server's side and writes the client's. |
| [sqlite](sqlite/) | An offset table: pointers in key order, cells filling the page backwards, and the two things a real one asked for that situ has not got. Also the file header, whose sixteen-byte magic is the longest pinned byte run here. project.md section 9.3. |
| [packet](packet/) | The security position: the doom principle as a stage gate, and tag coverage against in-place mutation. project.md example 5.3. |
| [registers](register/) | The MMIO target, where a missing setter is the deliverable: `access_width` plus `no_rmw` makes setting one bit a compile error. project.md example 15.2. |
| [dnsname](dnsname/) | The boundary, in one file: situ describes a compressed name completely and walks it, and cannot follow the pointer -- the difference is the view model rather than a gap. Walking it is what turned a variant's extent from "unknowable" into a switch on the discriminant. Also the one weakening a schema has to declare because the layout does not imply it. |
| [ipv6ext](ipv6ext/) | A self-describing chain: each header names what follows, and the run ends after the one that names something else. The construct SMTP asked for first and did not get, because one protocol is not evidence. |
| [smtp](smtp/) | A fixed-width number written in digits, a body ending at a dot on its own line -- and the one framing rule in this directory that situ cannot express, said in the schema rather than in a footnote. |
| [http](http/) | Text, which situ said for a long time it would not describe: delimited fields, a header block ending at a blank line, and a status code written in digits. Read the three warnings it produces as the bill for framing in text. project.md section 8.6. |
| [ble](ble/) | A count of records that each say how long they are, which is the construct this example added: `num` reports with no stride to index by, so the run is walked. Written from the Linux Bluetooth stack, and the two facts a header alone cannot give -- an RSSI trailing a flexible array, a zero length ending a run -- come from its parsers. |
| [netlink](netlink/) | Host byte order: the wire is whatever the sending machine uses, which costs `canonical` on every field and is why `endian native` has to be declared. Attributes padded to four bytes with `align_up`, and a variant on the message type. Written from the kernel's own netlink walk, and its vector is bytes a `NETLINK_ROUTE` socket handed back. |
| [cpio](cpio/) | Every number written in ASCII hexadecimal, eight digits wide: `hex` is the radix nothing had used, and a cpio header is thirteen of them in a row -- one of which drives the length of the name that follows. Written from `init/initramfs.c`, and its vectors are an archive GNU cpio wrote, padding and all. |
| [ustar](ustar/) | A tar header, where every number is octal digits that may stop short of their field -- `0000644` and a NUL, six digits, a NUL and a space, or eight NULs for zero -- which is what `[padded]` says. Its checksum adds every byte of the header with its own eight read as spaces, a `when` over the members' characters. The vectors are an archive GNU tar wrote. |
| [modbus](modbus/) | The same field meaning two layouts, with nothing in the bytes to say which: function code 03 is an address and a count going one way and a byte count coming back. Two structs over one enum, and the direction is the caller's -- which is the protocol having no field for it rather than a gap in situ. The exception response needs no construct at all: section 5 makes it a different function code, so it is an arm like any other. Its boundary is at the serial line, where RTU separates frames by 3.5 character times of silence. |
| [mqtt](mqtt/) | The protocol behind most of what is called IoT, and four constructs it puts together that this directory had only apart: a varint that is the frame's own length, a discriminated union over a four-bit type, a run of records ending where the packet does, and three packets whose body is *nothing* -- which is a zero-byte struct, so they stay in the same switch as everything else. Its boundary is PUBLISH's packet identifier, present when the QoS in the *fixed header* says so -- a variant switches on a field it can name, and an arm cannot see the struct the arm is in. Flag-gated presence itself turned out to be four lines and is used three times in the file (26.56). |
| [quic](quic/) | An Initial packet and HTTP/3's frames: an integer with no continuation bit, whose first byte is all that decides its length, sizing nearly everything. |
| [x509](x509/) | A certificate OpenSSL wrote: DER's length, a number whose width its first byte chooses, in a header of its own that sizes the body. |
| [wasm](wasm/) | A module clang wrote: sizes padded to five bytes for a linker, and signed LEB128 in its constants, where the sign is bit six of the last group. |
| [matroska](matroska/) | What ffmpeg writes down a pipe and GStreamer streams: an ID that keeps the bit saying its width, a size that drops it, a Segment of unknown size, and Clusters of unknown size that end before the next one. |
| [mpa](mpa/) | MPEG audio, the frames of an `.mp3`: no frame says its length, which is a code for the bit rate and one for the sample rate looked up in the standard's tables, `kbps[rate_row[version * 4 + layer] * 16 + bit_rate]`, and a title in the last 128 bytes, which only what is left tells from nothing. |
| [pci](pci/) | PCI configuration space, the registers every PCI Express function answers with: six address registers that are three to six addresses, `address addresses[] until sum(1 + wide) == 6`, and what the function can do in a linked list through the same 256 bytes, which `capability following at next & 0xfc` walks and `validate` refuses where it comes back to itself. |
| [sctp](sctp/) | SCTP, a packet of chunks of parameters and causes, each padded to four bytes its length leaves out, under a CRC-32C stored little-endian in a big-endian packet: `checksum u8 crc[4] covers(whole) is crc32c [self_as = 0, endian = little]`. |
| [smbios](smbios/) | What the firmware says of the machine, as `dmidecode --dump-bin` keeps it: each structure's version is its length, so `[version = length]` and `[since = 27]` say which fields are there, and strings behind it are named by number. |
| [ubx](ubx/) | u-blox's messages, what a GNSS receiver says: two sums modulo 256, one of the bytes and one of that sum after each, `kernel = fletcher(width = 16, modulus = 256)`, and a class and a number read together as one big-endian kind in a little-endian message. |
| [flac](flac/) | Frame numbers spelled as code points, read at the offsets `flac -a` gives, in a header of bit fields under a CRC-8. |
| [git](git/) | A pack's entries as `git verify-pack` lists them: a size sharing its first byte with a type, and a delta offset no number spells twice. |
| [riff](riff/) | A WAV ffmpeg wrote, with a chunk of odd size: padding the data decides, in an element of a run, which the next chunk has to start past. |
| [bitcoin](bitcoin/) | The genesis coinbase, whose hash is the published transaction id: CompactSize counting records of no one size, each with another as a length. |
| [cbor](cbor/) | RFC 8949's appendix A: a number that starts in the low bits of a byte, under a major type that is an ordinary bit field, and items that hold items through counted runs. |
| [hpack](hpack/) | RFC 7541's appendix C: an N-bit prefix integer of four widths, each chosen by the pattern above it, and a string length sharing its byte with the Huffman flag. |
| [keystore](keystore/) | A small private record, which is the shape most applications have and the one this directory had none of: four fields, a version byte, and a sealed tail. Written at the floor deliberately -- hand-rolled it is about twenty-five lines of `offset += N`, and the file says so. What it demonstrates is what changes that answer: the version bump re-lays the parameter block, so the map shows every field after it going `Dynamic`, and the sealed interior is `VerifyGated` in all four languages. Asked for by three projects that evaluated situ and could not find their own shape here (26.66). |
| [json](json/) | The mutual cycle, which situ refused until 0054 was amended: a value contains an object, an object contains members, and a member contains a value. Also the first recursion here through a *variant arm*, which is how a tagged tree is written. Read it for what it asked the language for: characters instead of hex codes, `until "a" | "b"` for a scalar that ends at whichever of a set comes first, and `before` for a delimiter that belongs to what follows rather than to what precedes it. `skip` for whitespace between tokens, which belongs to the token it precedes, so a pretty-printed document measures its own length. And `peek` (0057) closed the last of them: a JSON number's first character IS the byte that says it is a number, so the arm began one byte late and `number` could only be a byte run. It is a `scaled i64` now. What remains is the whitespace after the LAST token, which has no member to follow. |
| [rtc](rtc/) | BCD and fixed point, and the register file that made `bcd2 [bits = 7]` exist: a control bit sits above seven bits of packed decimal, which a nibble-per-digit type could not describe. Decision 0027. |
| [id3](id3/) | A synchsafe integer, which is the format's own answer to a length that must not look like an MPEG frame sync: 28 bits of it in four bytes, seven to a byte. The first reading of the format concluded situ needed a new scalar kind for it and was wrong -- it is a `u1 [must_be_zero]` and a `u7` four times over with the length an expression across them, every field at a static offset and the stuffing bits a claim `validate` checks rather than a comment. Also a member present only when a flag says so (mqtt's shape, here an eleven-byte extended header), a run of self-sized records carrying netlink's caveat, and one honest limit: the extended header's CRC-32 is stored bit-stuffed across five bytes, so no byte range holds the codec's output and `checksum` cannot bind it. The vectors are 209 bytes out of a real MP3, padding-free, which is the arrangement the frame run's stopping rule depends on. |
| [usb](usb/) | Three bytes, and the whole of decision 0046 in them: a five-bit CRC over an eleven-bit span, so neither the check field nor what it covers is a whole number of bytes. It is also this directory's only `bit_order lsb_first` message -- USB sends a token least significant bit first -- and writing it found three of the six readings assembling a straddling bit field the other way round (26.375), a fault 26.223 had recorded as one the corpus could not reach. Every constant is cited from `include/linux/usb/hcd.h` and `include/linux/usb.h` on the machine this was written on. |
| [png](png/) | The chunked image: an eight-byte signature, a CRC over each chunk, every chunk body typed, its text inflated by the generated zlib decoder within a cap, and rules across chunks -- a palette held to IHDR's bit depth, an animation's frame inside the image. The image data, plain and interlaced as seven passes. 200 real files keep their verdicts. |
| [dtls](dtls/) | A DTLS 1.2 record under AES-GCM, its key chosen by its epoch (decision 0040), the record with a connection ID, and the handshake in the clear before it. |
| [coap](coap/) | CoAP's options: a value sized by a nibble of its own tag, and an option number that is the running sum of the deltas before it. |
| [slip](slip/) | Serial-line framing by byte stuffing: END and ESC as `\xNN` constants and the escape as a codec. |
| [sexpr](sexpr/) | S-expressions as far as a layout reaches: atoms ended by a delimiter and lists that hold lists, read as data files are. |
| [pickle](pickle/) | Chromium's IPC pickle: a 32-bit count that counts UTF-16 code units, not bytes, and nothing on the wire saying which. |
| [register](register/) | Memory-mapped registers in the same lattice as wire formats: access modes, side effects on read and write, reset values. |

## Waiting on later phases

None: every example that was gated on a phase has had its phase land. The
`// STATUS: needs phase N.` convention stays documented here because the next
construct to be gated will use it, and the test suite still enforces it for any
example that carries the marker.

## Reading them

```
situc dump-ast example/ipv4/ipv4.situ
situc map      example/ipv4/ipv4.situ
situc map --format=summary example/ntp/ntp.situ
situc map --check example/ipv4/ipv4.situ    # fails if the committed map drifted
situc advise   example/message/message.situ # ranked, costed suggestions
situc gen-checks example/tcp/tcp.situ       # tests that hold the accessors to the map
situc explain  example/message/message.situ message.recs[].value
```

Each buildable example carries a committed `*.situ.map` beside its schema. That
is the capability vector of every field, and it is the artifact worth reading:
the maps are where these stop being documentation and start being the point.

The map is regenerated and compared by the test suite, so a change to the
compiler that moves a field or weakens an axis shows up as a reviewable diff in
the same commit. Regenerate one with:

```
python3 -m situc.cli map example/ipv4/ipv4.situ > example/ipv4/ipv4.situ.map
```

Requirements the current build cannot decide are reported rather than passed
over, with the phase that will decide them. A failing `assert` is reported as a
warning and the build continues, which is what `packet` uses to demonstrate the
conflict between in-place mutation and tag coverage without failing its own
build; the `require` form of the same check, and the exact text of its
diagnostic, are pinned in `test/unit/test_crypto.py`.

## What they are for

Three jobs, in order of how much they matter:

1. **Design pressure made visible.** ipv4 against tcp is the clearest pair: the
   same density of bit packing, but one of them straddles and the other does
   not, and that is a property of the wire format rather than of the schema.
   `protobuf` is the other end of the range: a format that gives up almost
   every capability, described faithfully and with each loss accounted for.
2. **Test material.** Every schema here is parsed by the test suite, the
   buildable ones are checked to round-trip, their committed maps are
   regenerated and compared, and their generated C is compiled warning-clean
   on host and aarch64. Every one of them then has a `gen-checks` suite built
   and run against its own accessors, so every construct in the language has
   generated code that is executed rather than merely compiled -- which was not
   true before that command existed.
3. **A place to put generated code.** Each directory holds its schema and its
   capability map; generated `.h`/`.c` land in the build tree rather than being
   committed, so a codegen change cannot leave a stale copy behind.
