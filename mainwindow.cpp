#include "mainwindow.h"

#include <QListWidget>
#include <QScrollArea>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QPushButton>
#include <QFileDialog>
#include <QFile>
#include <QTextStream>
#include <QTextBrowser>
#include <QLabel>
#include <QFrame>
#include <QFileInfo>
#include <QRegularExpression>
#include <QFont>
#include <QPalette>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent),
      m_fileList(nullptr),
      m_scrollArea(nullptr),
      m_resultsContainer(nullptr),
      m_resultsLayout(nullptr)
{
    setupUi();
}

void MainWindow::setupUi()
{
    QWidget *central = new QWidget(this);
    setCentralWidget(central);

    QHBoxLayout *mainLayout = new QHBoxLayout(central);
    mainLayout->setContentsMargins(8, 8, 8, 8);
    mainLayout->setSpacing(8);

    // Левая колонка (загрузка файлов)
    QWidget *leftPanel = new QWidget(this);
    QVBoxLayout *leftLayout = new QVBoxLayout(leftPanel);
    leftLayout->setContentsMargins(0, 0, 0, 0);
    leftLayout->setSpacing(6);

    QPushButton *addButton = new QPushButton(tr("Добавить .cpp файлы"), leftPanel);
    QPushButton *clearButton = new QPushButton(tr("Очистить"), leftPanel);
    m_fileList = new QListWidget(leftPanel);
    m_fileList->setSelectionMode(QAbstractItemView::ExtendedSelection);

    leftLayout->addWidget(addButton);
    leftLayout->addWidget(clearButton);
    leftLayout->addWidget(m_fileList, 1);

    // Правая колонка (результаты)
    m_resultsContainer = new QWidget(this);
    m_resultsLayout = new QVBoxLayout(m_resultsContainer);
    m_resultsLayout->setContentsMargins(0, 0, 0, 0);
    m_resultsLayout->setSpacing(8);
    m_resultsLayout->addStretch(1);

    m_scrollArea = new QScrollArea(this);
    m_scrollArea->setWidget(m_resultsContainer);
    m_scrollArea->setWidgetResizable(true);
    m_scrollArea->setFrameShape(QFrame::NoFrame);
    m_scrollArea->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    m_scrollArea->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);

    mainLayout->addWidget(leftPanel, 1);
    mainLayout->addWidget(m_scrollArea, 2);

    setWindowTitle(tr("Анализатор небезопасных функций"));

    connect(addButton, &QPushButton::clicked, this, &MainWindow::addFiles);
    connect(clearButton, &QPushButton::clicked, this, &MainWindow::clearAll);
    // При изменении списка файлов можно пересканировать
    connect(m_fileList, &QListWidget::itemChanged, this, &MainWindow::rescanFiles);
}

void MainWindow::addFiles()
{
    QStringList files = QFileDialog::getOpenFileNames(
        this,
        tr("Выберите .cpp файлы"),
        QString(),
        tr("C++ файлы (*.cpp);;Все файлы (*.*)")
    );

    if (files.isEmpty())
        return;

    // Добавляем файлы в список (без дубликатов)
    for (const QString &path : files) {
        bool exists = false;
        for (int i = 0; i < m_fileList->count(); ++i) {
            auto *it = m_fileList->item(i);
            if (it->data(Qt::UserRole).toString() == path) {
                exists = true;
                break;
            }
        }
        if (!exists) {
            QListWidgetItem *item = new QListWidgetItem(QFileInfo(path).fileName(), m_fileList);
            item->setData(Qt::UserRole, path);
            item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
            item->setCheckState(Qt::Checked);
        }
    }

    rescanFiles();
}

void MainWindow::clearAll()
{
    m_fileList->clear();
    clearResults();
}

void MainWindow::clearResults()
{
    if (!m_resultsLayout)
        return;

    // Полностью очищаем layout
    QLayoutItem *item;
    while ((item = m_resultsLayout->takeAt(0)) != nullptr) {
        if (QWidget *w = item->widget())
            w->deleteLater();
        delete item;
    }

    // Оставляем один растягивающий элемент внизу
    m_resultsLayout->addStretch(1);
}

void MainWindow::rescanFiles()
{
    clearResults();

    for (int i = 0; i < m_fileList->count(); ++i) {
        QListWidgetItem *item = m_fileList->item(i);
        if (item->checkState() == Qt::Checked) {
            const QString path = item->data(Qt::UserRole).toString();
            processFile(path);
        }
    }
}

void MainWindow::processFile(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text))
        return;

    QTextStream in(&file);
#if QT_VERSION < QT_VERSION_CHECK(6, 0, 0)
    in.setCodec("UTF-8");
#endif

    QStringList lines;
    while (!in.atEnd()) {
        lines << in.readLine();
    }

    if (lines.isEmpty())
        return;

    QRegularExpression re(R"(\b(gets|strcpy|sprintf)\s*\()");
    for (int i = 0; i < lines.size(); ++i) {
        const QString &line = lines[i];

        QRegularExpressionMatchIterator it = re.globalMatch(line);
        while (it.hasNext()) {
            QRegularExpressionMatch m = it.next();
            QString funcName = m.captured(1);

            Finding f;
            f.filePath = path;
            f.lineNumber = i + 1;
            f.functionName = funcName;
            f.allLines = lines;
            f.dangerLine = i;
            f.contextStart = qMax(0, i - 3);
            f.contextEnd   = qMin(lines.size() - 1, i + 3);

            QString warning;
            f.suggestionLine = buildSuggestion(line, funcName, warning);
            f.warningText = warning;

            addFindingWidget(f);
        }
    }
}

QString MainWindow::buildSuggestion(const QString &line,
                                    const QString &funcName,
                                    QString &warningText) const
{
    QString suggestion;

    if (funcName == "gets") {
        // gets(buf) -> std::getline(std::cin, buf);
        QRegularExpression re(R"(\bgets\s*\(\s*([^)]+)\))");
        QRegularExpressionMatch m = re.match(line);
        QString arg = m.hasMatch() ? m.captured(1).trimmed() : QStringLiteral("buffer");

        warningText =
            tr("Функция gets небезопасна: не контролирует размер буфера.\n"
               "Рекомендуется использовать std::getline (например, std::getline(std::cin, %1);).")
                .arg(arg);
        suggestion = QStringLiteral("std::getline(std::cin, %1);").arg(arg);
    } else if (funcName == "strcpy") {
        // strcpy(dst, src) -> dst = src;  (при использовании std::string)
        QRegularExpression re(R"(\bstrcpy\s*\(\s*([^,]+)\s*,\s*([^)]+)\))");
        QRegularExpressionMatch m = re.match(line);
        QString dst = m.hasMatch() ? m.captured(1).trimmed() : QStringLiteral("dst");
        QString src = m.hasMatch() ? m.captured(2).trimmed() : QStringLiteral("src");

        warningText =
            tr("Функция strcpy потенциально небезопасна (нет проверки длины).\n"
               "Рекомендуется использовать std::string и оператор присваивания.");
        suggestion = QStringLiteral("%1 = %2;  // std::string").arg(dst, src);
    } else if (funcName == "sprintf") {
        // sprintf(buf, fmt, ...) -> buf = fmt::format(fmt, ...);
        QRegularExpression re(R"(\bsprintf\s*\(\s*([^,]+)\s*,\s*([^,]+)(.*)\))");
        QRegularExpressionMatch m = re.match(line);
        QString dst  = m.hasMatch() ? m.captured(1).trimmed() : QStringLiteral("dst");
        QString fmt  = m.hasMatch() ? m.captured(2).trimmed() : QStringLiteral("fmt");
        QString args = m.hasMatch() ? m.captured(3).trimmed() : QStringLiteral("/* args */");

        warningText =
            tr("Функция sprintf небезопасна (нет ограничения длины записываемой строки).\n"
               "Рекомендуется использовать fmt::format или безопасные аналоги со строками.");
        suggestion = QStringLiteral("%1 = fmt::format(%2%3);").arg(dst, fmt, args.isEmpty() ? QString() : args);
    } else {
        warningText.clear();
    }

    return suggestion;
}

void MainWindow::addFindingWidget(const Finding &f)
{
    // Контейнер блока
    QFrame *frame = new QFrame(m_resultsContainer);
    frame->setFrameShape(QFrame::StyledPanel);
    frame->setFrameShadow(QFrame::Plain);
    frame->setLineWidth(1);
    frame->setStyleSheet(
        "QFrame {"
        "  border-radius: 4px;"
        "  border: 1px solid #cccccc;"
        "  background: #f9f9f9;"
        "}"
    );

    QVBoxLayout *v = new QVBoxLayout(frame);
    v->setContentsMargins(8, 8, 8, 8);
    v->setSpacing(4);

    // Заголовок (имя файла + номер строки)
    QString headerText = QStringLiteral("%1 — строка %2")
                             .arg(QFileInfo(f.filePath).fileName())
                             .arg(f.lineNumber);
    QLabel *header = new QLabel(headerText, frame);
    QFont headerFont = header->font();
    headerFont.setBold(true);
    header->setFont(headerFont);
    v->addWidget(header);

    // Виджет с кодом
    QTextBrowser *codeView = new QTextBrowser(frame);
    codeView->setReadOnly(true);
    QFont monoFont(QStringLiteral("Consolas"));
    monoFont.setStyleHint(QFont::Monospace);
    monoFont.setPointSize(9);
    codeView->setFont(monoFont);
    codeView->setFrameShape(QFrame::NoFrame);

    QString html;
    html += "<pre style=\"font-family: Consolas, monospace; font-size: 9pt; margin:0;\">\n";

    for (int i = f.contextStart; i <= f.contextEnd; ++i) {
        int num = i + 1;
        QString code = f.allLines[i].toHtmlEscaped();
        QString lineWithNum =
            QStringLiteral("%1 | %2")
                .arg(num, 4, 10, QChar(' '))
                .arg(code);

        if (i == f.dangerLine) {
            // Опасная строка (красным фоном)
            html += QStringLiteral(
                       "<span style=\"background-color:#ffdddd; color:#a00000;\"><b>%1</b></span>\n")
                        .arg(lineWithNum);

            // Строка с предложенным исправлением (зелёная)
            QString suggestionEsc = f.suggestionLine.toHtmlEscaped();
            QString suggestionWithPrefix =
                QStringLiteral("     | %1").arg(suggestionEsc);

            html += QStringLiteral(
                       "<span style=\"background-color:#ddffdd; color:#006400;\">%1</span>\n")
                        .arg(suggestionWithPrefix);
        } else {
            html += lineWithNum + "\n";
        }
    }

    html += "</pre>";
    codeView->setHtml(html);
    v->addWidget(codeView);

    // Предупреждение под кодом
    QLabel *warning = new QLabel(f.warningText, frame);
    warning->setWordWrap(true);
    warning->setStyleSheet("color:#b00020;");
    v->addWidget(warning);

    m_resultsLayout->insertWidget(m_resultsLayout->count() - 1, frame);
}