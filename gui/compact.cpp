#include "compact.h"

#include <QApplication>
#include <QHeaderView>
#include <QProxyStyle>
#include <QTableView>

namespace {

class compact_style : public QProxyStyle {
public:
	using QProxyStyle::QProxyStyle;
	int pixelMetric(PixelMetric metric, const QStyleOption *option, const QWidget *widget) const override
	{
		switch (metric) {
		case PM_LayoutLeftMargin:
		case PM_LayoutTopMargin:
		case PM_LayoutRightMargin:
		case PM_LayoutBottomMargin:
		case PM_LayoutHorizontalSpacing:
		case PM_LayoutVerticalSpacing:
			return 4;
		default:
			return QProxyStyle::pixelMetric(metric, option, widget);
		}
	}
};

} // namespace

void compact_layouts(QApplication &app)
{
	// Over the style there is, by its name: the proxy makes one of its own,
	// and has none itself.
	if (!app.style()->name().isEmpty())
		app.setStyle(new compact_style(app.style()->name()));
}

void compact_rows(QTableView *table)
{
	QHeaderView *rows = table->verticalHeader();
	rows->setDefaultSectionSize(rows->minimumSectionSize());
}
