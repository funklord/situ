# gui/gui.pro -- qmake project for situ-edit-gui, the Qt Widgets frontend of
# decision 0034: a window, or with qtty the same window on a terminal
# (`--tui`).
#
# Built by the root Makefile's `make gui`, which hands qmake SITU_BUILD, the
# directory the binary goes in, and, where qtty is checked out,
# QTTY_LIB_DIR, where it built libqtty.a. Not by a bare `make`: this is the
# one part of situ with a third-party dependency, and `situc`, `situ-edit`
# and the curses `situ-edit-tui` need Python and nothing else (0034).
#
# qmake rather than CMake, as hull and netcfgd build theirs: qtty is a
# qmake library with a .pri to include, and one build system per window
# across the workspace is the one a reader already knows.
#
# No QtQuick and no QML: qtty draws Widgets, which a scene graph would not
# survive.

TEMPLATE = app
TARGET = situ-edit-gui
QT += widgets
# The window icon's fallback, the SVG the package installs (main.cpp).
RESOURCES += gui.qrc
CONFIG += c++17
CONFIG -= app_bundle

isEmpty(SITU_BUILD): error("gui.pro: SITU_BUILD is not set; build with `make gui` from the root")
DESTDIR = $$SITU_BUILD

# -Os, said, or qmake's -O2 stays; and the size rule's unreachable sections
# dropped at link.
QMAKE_CXXFLAGS_RELEASE -= -O2
QMAKE_CXXFLAGS_RELEASE += -Os
QMAKE_CXXFLAGS += -ffunction-sections -fdata-sections -Wall -Wextra
QMAKE_LFLAGS += -Wl,--gc-sections

ROOT = $$PWD/..
# The copies of qtty and qtkit, as the Makefile hands them (a consumer's
# own, or this tree's submodules).
isEmpty(QTTY_DIR): QTTY_DIR = $$ROOT/qtty
isEmpty(QTKIT_DIR): QTKIT_DIR = $$ROOT/qtkit

# The version, in a header and not on the command line: an object does not
# depend on its flags, and the window packaged under the first new VERSION
# went on saying the old one (26.1407). Written only when it moves, and qmake
# run again when the file does.
INCLUDEPATH += $$OUT_PWD
# qtty.pri turns off the scan of INCLUDEPATH and asks for the same in
# DEPENDPATH: without it no object depended on the version's header or on
# qtkit's, and a package said 1.10 around a window that said 1.09.
DEPENDPATH += $$OUT_PWD $$QTKIT_DIR/include
SITU_VERSION = $$cat($$ROOT/VERSION, singleline)
VERSION_LINE = "$${LITERAL_HASH}define SITU_VERSION \"$$SITU_VERSION\""
VERSION_WAS = $$cat($$OUT_PWD/version_stamp.h, lines)
!equals(VERSION_WAS, $$VERSION_LINE): write_file($$OUT_PWD/version_stamp.h, VERSION_LINE)
QMAKE_INTERNAL_INCLUDED_FILES += $$ROOT/VERSION

# qtty: the same window on a terminal. Optional, as the Makefile decides:
# without it situ-edit-gui is the window alone and says so when asked for
# --tui, and the terminal frontend that needs nothing is situ-edit-tui.
!isEmpty(QTTY_LIB_DIR):exists($$QTTY_LIB_DIR/libqtty.a) {
	include($$QTTY_DIR/qtty.pri)
	DEFINES += SITU_QTTY
	LIBS += -L$$QTTY_LIB_DIR -lqtty
	PRE_TARGETDEPS += $$QTTY_LIB_DIR/libqtty.a
	QT += dbus
}

# qtkit: the Qt Widgets pieces the GUIs share, vendored at the root
# (harmonization.md). The theme is its, and replaced this window's own
# desktop_scheme.cpp, which was one of the five copies it was gathered
# from. QtDBus before the include, or qtkit sees none and leaves the
# freedesktop portal out.
QT += dbus
include($$QTKIT_DIR/qtkit.pri)

SOURCES += \
	cell_editor.cpp \
	main.cpp \
	session.cpp \
	window.cpp

HEADERS += \
	cell_editor.h \
	session.h \
	window.h
