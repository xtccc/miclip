// SPDX-License-Identifier: MIT
// KDE Purpose (Dolphin "Share" menu) plugin for MiClip.
//
// Dolphin's Share submenu lists Purpose plugins of type Export. This plugin
// receives the selected file URLs in Job::data()["urls"] and hands them to
// the running MiClip instance via `miclip --send-files <paths...>`; MiClip
// uses MyGo's single-instance forwarding to deliver the paths to the tray app.

#include <KPluginFactory>
#include <KPluginMetaData>
#include <Purpose/Job>
#include <Purpose/PluginBase>

#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonObject>
#include <QProcess>
#include <QStandardPaths>
#include <QTimer>
#include <QUrl>

class MiclipJob : public Purpose::Job
{
    Q_OBJECT
public:
    explicit MiclipJob(QObject *parent = nullptr)
        : Purpose::Job(parent)
    {
    }

    void start() override
    {
        // Purpose::JobController::startJob() connects to KJob::result before
        // calling start(), but only switches its state to Running afterwards.
        // Completing synchronously here makes the controller end up in
        // Running with a finished/deleted job, and its elapsed-time timer
        // then dereferences the dangling job. Defer the work so completion
        // happens after start() has returned.
        QTimer::singleShot(0, this, &MiclipJob::send);
    }

private:
    void send()
    {
        QStringList files;
        const QJsonArray urls = data().value(QStringLiteral("urls")).toArray();
        for (const QJsonValue &value : urls) {
            const QString raw = value.toString();
            if (raw.isEmpty()) {
                continue;
            }
            const QUrl url(raw);
            const QString path = url.isLocalFile() ? url.toLocalFile() : raw;
            if (!path.isEmpty() && QFileInfo::exists(path)) {
                files.append(path);
            }
        }
        if (files.isEmpty()) {
            setError(KJob::UserDefinedError);
            setErrorText(QStringLiteral("MiClip: no local files to send"));
            emitResult();
            return;
        }

        QString executable = QStandardPaths::findExecutable(QStringLiteral("miclip"));
        if (executable.isEmpty()) {
            const QString fallback = QDir::homePath() + QStringLiteral("/.local/bin/miclip");
            if (QFileInfo(fallback).isExecutable()) {
                executable = fallback;
            }
        }
        if (executable.isEmpty()) {
            setError(KJob::UserDefinedError);
            setErrorText(QStringLiteral("MiClip executable not found"));
            emitResult();
            return;
        }

        QStringList args;
        args << QStringLiteral("--send-files") << files;
        if (!QProcess::startDetached(executable, args)) {
            setError(KJob::UserDefinedError);
            setErrorText(QStringLiteral("Could not start MiClip"));
        }
        emitResult();
    }
};

class MiclipPlugin : public Purpose::PluginBase
{
    Q_OBJECT
public:
    explicit MiclipPlugin(QObject *parent = nullptr,
                          const KPluginMetaData &metaData = {},
                          const QVariantList &args = {})
        : Purpose::PluginBase(parent)
    {
        Q_UNUSED(metaData);
        Q_UNUSED(args);
    }

    Purpose::Job *createJob() const override
    {
        return new MiclipJob();
    }
};

K_PLUGIN_CLASS_WITH_JSON(MiclipPlugin, "miclip_purpose.json")

#include "miclip_purpose.moc"
