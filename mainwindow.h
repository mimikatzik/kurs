#pragma once

#include <QMainWindow>
#include <QStringList>

class QListWidget;
class QScrollArea;
class QWidget;
class QVBoxLayout;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);

private slots:
    void addFiles();
    void clearAll();
    void rescanFiles();

private:
    struct Finding {
        QString filePath;
        int lineNumber;       // 1-based
        int contextStart;     // 0-based
        int contextEnd;       // 0-based
        int dangerLine;       // 0-based
        QString functionName;
        QString suggestionLine;
        QString warningText;
        QStringList allLines;
    };

    QListWidget   *m_fileList;
    QScrollArea   *m_scrollArea;
    QWidget       *m_resultsContainer;
    QVBoxLayout   *m_resultsLayout;

    void setupUi();
    void clearResults();
    void processFile(const QString &path);
    void addFindingWidget(const Finding &f);

    QString buildSuggestion(const QString &line,
                            const QString &funcName,
                            QString &warningText) const;
};