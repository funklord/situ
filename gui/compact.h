// Windows as compact as the desktop's own programs (harmonization.md). qtview's
// app/compact.{h,cpp}, until qtkit holds it.
#ifndef COMPACT_H
#define COMPACT_H

class QApplication;
class QTableView;

// Four pixels round a layout and between what is in it, for every window,
// where Qt's are nine and six, met again in each page inside a page.
void compact_layouts(QApplication &app);
// Rows as tall as their text needs, where Qt's are 30 pixels.
void compact_rows(QTableView *table);

#endif
