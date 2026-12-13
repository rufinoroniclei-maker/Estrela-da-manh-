#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <pcap.h>

#include "memory.hpp"
#include "protocol.hpp"

#include <QAbstractItemView>
#include <QApplication>
#include <QByteArray>
#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMap>
#include <QMessageBox>
#include <QMetaObject>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QSet>
#include <QSpinBox>
#include <QSplitter>
#include <QStringList>
#include <QTableWidget>
#include <QTextStream>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>
#include <QtEndian>

#include <atomic>
#include <cstdint>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace {

struct EndpointStats {
    quint64 packetsIn = 0;
    quint64 packetsOut = 0;
    QString lastSeen;
    QString nick;
};

class NumericTableWidgetItem final : public QTableWidgetItem {
public:
    NumericTableWidgetItem(const QString& text, qulonglong sortKey)
        : QTableWidgetItem(text) {
        setData(Qt::UserRole, sortKey);
    }

    bool operator<(const QTableWidgetItem& other) const override {
        bool okA = false;
        bool okB = false;
        const qulonglong a = data(Qt::UserRole).toULongLong(&okA);
        const qulonglong b = other.data(Qt::UserRole).toULongLong(&okB);
        if (okA && okB)
            return a < b;
        return QTableWidgetItem::operator<(other);
    }
};

QString ipv4String(const u_char* p) {
    char buf[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET, p, buf, sizeof(buf)))
        return {};
    return QString::fromLatin1(buf);
}

QString sanitizeFirewallRuleName(const QString& s) {
    QString v = s;
    v.remove('"');
    v.remove('\r');
    v.remove('\n');
    return v;
}

bool hasUsableIpv4(const pcap_if_t* dev) {
    if (!dev)
        return false;
    for (const pcap_addr_t* a = dev->addresses; a; a = a->next) {
        if (!a->addr || a->addr->sa_family != AF_INET)
            continue;
        const auto* sin = reinterpret_cast<const sockaddr_in*>(a->addr);
        const quint32 ipHost = qFromBigEndian<quint32>(
            reinterpret_cast<const quint8*>(&sin->sin_addr.s_addr));
        if (ipHost == 0)
            continue;
        if ((ipHost & 0xFF000000u) == 0x7F000000u)
            continue;
        if ((ipHost & 0xFFFF0000u) == 0xA9FE0000u)
            continue;
        return true;
    }
    return false;
}

int scoreAdapter(const pcap_if_t* dev) {
    if (!dev)
        return -999;
    const QString label = (dev->description ? QString::fromLocal8Bit(dev->description)
                                          : QString::fromLocal8Bit(dev->name)).toLower();
    int score = hasUsableIpv4(dev) ? 100 : 0;
    if (label.contains(QStringLiteral("ethernet")) || label.contains(QStringLiteral("wi-fi")) ||
        label.contains(QStringLiteral("wifi")) || label.contains(QStringLiteral("802.11")) ||
        label.contains(QStringLiteral("gbe")) || label.contains(QStringLiteral("realtek")) ||
        label.contains(QStringLiteral("intel"))) {
        score += 30;
    }
    if (label.contains(QStringLiteral("wan miniport")) || label.contains(QStringLiteral("loopback")) ||
        label.contains(QStringLiteral("teredo")) || label.contains(QStringLiteral("isatap")) ||
        label.contains(QStringLiteral("bluetooth"))) {
        score -= 150;
    }
    return score;
}

GameKind detectGame(QString* processNameOut = nullptr) {
    if (findProcessIdByName(QStringLiteral("iw4mp.exe"))) {
        if (processNameOut)
            *processNameOut = QStringLiteral("iw4mp.exe");
        return GameKind::MW2;
    }
    if (findProcessIdByName(QStringLiteral("iw5mp.exe"))) {
        if (processNameOut)
            *processNameOut = QStringLiteral("iw5mp.exe");
        return GameKind::MW3;
    }
    return GameKind::Unknown;
}

QString defaultAobFor(GameKind g) {
    Q_UNUSED(g);
    return QStringLiteral("45 33 C0 48 8D 0D ?? ?? ?? ?? 33 D2 E8 ?? ?? ?? ?? 4C 8D 0D");
}

}  // namespace

class MainWindow final : public QMainWindow {
public:
    MainWindow() {
        setWindowTitle(QStringLiteral("MW Lobby Admin Roni"));
        resize(1320, 860);
        setStyleSheet(QStringLiteral(
            "QMainWindow, QWidget { background:#111827; color:#e5e7eb; font-family:Segoe UI; font-size:10pt; }"
            "QPushButton, QComboBox, QLineEdit, QSpinBox { background:#263449; border:1px solid #42536b; border-radius:6px; padding:7px; }"
            "QPushButton:hover { background:#344861; }"
            "QPushButton:disabled { background:#1b2434; color:#64748b; }"
            "QTableWidget, QPlainTextEdit { background:#172235; alternate-background-color:#1d2b40; gridline-color:#334155; border:1px solid #334155; }"
            "QHeaderView::section { background:#263449; padding:8px; border:0; }"
            "QGroupBox { border:1px solid #334155; border-radius:8px; margin-top:10px; padding-top:12px; }"));

        auto* root = new QWidget(this);
        auto* layout = new QVBoxLayout(root);

        auto* gameRow = new QHBoxLayout();
        gameLabel_ = new QLabel(QStringLiteral("Jogo: detectando..."));
        detectButton_ = new QPushButton(QStringLiteral("Detectar MW2/MW3"));
        gameRow->addWidget(gameLabel_, 1);
        gameRow->addWidget(detectButton_);
        layout->addLayout(gameRow);

        auto* top = new QHBoxLayout();
        top->addWidget(new QLabel(QStringLiteral("Interface:")));
        adapters_ = new QComboBox();
        adapters_->setMinimumWidth(400);
        top->addWidget(adapters_, 1);
        refreshButton_ = new QPushButton(QStringLiteral("Atualizar"));
        top->addWidget(refreshButton_);
        layout->addLayout(top);

        auto* controls = new QHBoxLayout();
        startButton_ = new QPushButton(QStringLiteral("Iniciar captura"));
        stopButton_ = new QPushButton(QStringLiteral("Parar captura"));
        stopButton_->setEnabled(false);
        memNickButton_ = new QPushButton(QStringLiteral("Ler nicks da memoria"));
        blockButton_ = new QPushButton(QStringLiteral("Bloquear IP"));
        unblockButton_ = new QPushButton(QStringLiteral("Desbloquear IP"));
        exportButton_ = new QPushButton(QStringLiteral("Exportar CSV"));
        controls->addWidget(startButton_);
        controls->addWidget(stopButton_);
        controls->addWidget(memNickButton_);
        controls->addWidget(blockButton_);
        controls->addWidget(unblockButton_);
        controls->addStretch();
        controls->addWidget(exportButton_);
        layout->addLayout(controls);

        auto* fhBox = new QGroupBox(QStringLiteral("Force Host (externo, sem DLL)"));
        auto* fh = new QVBoxLayout(fhBox);
        auto* r1 = new QHBoxLayout();
        r1->addWidget(new QLabel(QStringLiteral("Processo:")));
        processNameEdit_ = new QLineEdit(QStringLiteral("iw4mp.exe"));
        processNameEdit_->setMaximumWidth(120);
        r1->addWidget(processNameEdit_);
        r1->addWidget(new QLabel(QStringLiteral("Offset/alvo (hex):")));
        offsetEdit_ = new QLineEdit(QStringLiteral("0"));
        offsetEdit_->setMaximumWidth(160);
        r1->addWidget(offsetEdit_);
        r1->addWidget(new QLabel(QStringLiteral("Valor:")));
        forceValueSpin_ = new QSpinBox();
        forceValueSpin_->setRange(0, 255);
        forceValueSpin_->setValue(1);
        forceValueSpin_->setMaximumWidth(70);
        r1->addWidget(forceValueSpin_);
        usePointerPlus12_ = new QCheckBox(QStringLiteral("ptr+12 (party*)"));
        usePointerPlus12_->setChecked(false);
        r1->addWidget(usePointerPlus12_);
        r1->addStretch();
        fh->addLayout(r1);

        auto* r2 = new QHBoxLayout();
        r2->addWidget(new QLabel(QStringLiteral("Pattern AOB:")));
        patternEdit_ = new QLineEdit(defaultAobFor(GameKind::MW2));
        r2->addWidget(patternEdit_, 1);
        scanButton_ = new QPushButton(QStringLiteral("Escanear pattern"));
        r2->addWidget(scanButton_);
        fh->addLayout(r2);

        auto* r3 = new QHBoxLayout();
        forceHostButton_ = new QPushButton(QStringLiteral("Ativar Force Host"));
        forceHostButton_->setCheckable(true);
        r3->addWidget(forceHostButton_);
        forceHostStatus_ = new QLabel(QStringLiteral("Inativo"));
        r3->addWidget(forceHostStatus_, 1);
        fh->addLayout(r3);
        layout->addWidget(fhBox);

        search_ = new QLineEdit();
        search_->setPlaceholderText(QStringLiteral("Filtrar por nick, IP, porta ou status..."));
        layout->addWidget(search_);

        auto* splitter = new QSplitter(Qt::Vertical, this);

        table_ = new QTableWidget(0, 7);
        table_->setHorizontalHeaderLabels(
            {QStringLiteral("Nick"), QStringLiteral("IP"), QStringLiteral("Porta"),
             QStringLiteral("Pacotes in/out"), QStringLiteral("Direcao"),
             QStringLiteral("Status"), QStringLiteral("Ultima atividade")});
        table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        table_->setSelectionMode(QAbstractItemView::SingleSelection);
        table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table_->setAlternatingRowColors(true);
        table_->setSortingEnabled(true);
        splitter->addWidget(table_);

        auto* logBox = new QGroupBox(QStringLiteral("Log de diagnostico e engenharia reversa"));
        auto* logLayout = new QVBoxLayout(logBox);
        auto* logHeader = new QHBoxLayout();
        verbosePacketLog_ = new QCheckBox(QStringLiteral("Registrar eventos partystate"));
        verbosePacketLog_->setChecked(true);
        clearLogButton_ = new QPushButton(QStringLiteral("Limpar log"));
        logHeader->addWidget(verbosePacketLog_);
        logHeader->addStretch();
        logHeader->addWidget(clearLogButton_);
        logLayout->addLayout(logHeader);

        logView_ = new QPlainTextEdit();
        logView_->setReadOnly(true);
        logView_->setMaximumBlockCount(500);
        logView_->setMinimumHeight(130);
        logLayout->addWidget(logView_);
        splitter->addWidget(logBox);

        splitter->setStretchFactor(0, 3);
        splitter->setStretchFactor(1, 1);
        layout->addWidget(splitter, 1);

        status_ = new QLabel(isRunningElevated()
                                 ? QStringLiteral("Pronto (Administrador).")
                                 : QStringLiteral("Pronto (sem Admin: Firewall e memoria podem exigir elevacao)."));
        layout->addWidget(status_);
        setCentralWidget(root);

        connect(detectButton_, &QPushButton::clicked, this, [this] { detectAndApplyGame(true); });
        connect(refreshButton_, &QPushButton::clicked, this, [this] { loadAdapters(); });
        connect(startButton_, &QPushButton::clicked, this, [this] { startCapture(); });
        connect(stopButton_, &QPushButton::clicked, this, [this] { stopCapture(); });
        connect(memNickButton_, &QPushButton::clicked, this, [this] { readNicksFromMemory(); });
        connect(blockButton_, &QPushButton::clicked, this, [this] { changeFirewall(true); });
        connect(unblockButton_, &QPushButton::clicked, this, [this] { changeFirewall(false); });
        connect(exportButton_, &QPushButton::clicked, this, [this] { exportCsv(); });
        connect(search_, &QLineEdit::textChanged, this, [this] { filterRows(); });
        connect(offsetEdit_, &QLineEdit::textEdited, this, [this] { resolvedAddress_ = parseManualOffset(); });
        connect(scanButton_, &QPushButton::clicked, this, [this] { runPatternScan(); });
        connect(clearLogButton_, &QPushButton::clicked, logView_, &QPlainTextEdit::clear);
        connect(forceHostButton_, &QPushButton::toggled, this, [this](bool on) {
            if (on)
                startForceHost();
            else
                stopForceHost();
        });

        appendLog(isRunningElevated()
                      ? QStringLiteral("Aplicativo iniciado com privilegios de Administrador.")
                      : QStringLiteral("Aviso: aplicativo iniciado sem privilegios de Administrador."));
        loadAdapters();
        detectAndApplyGame(true);

        auto* timer = new QTimer(this);
        connect(timer, &QTimer::timeout, this, [this] {
            if (game_.load() == GameKind::Unknown)
                detectAndApplyGame(false);
        });
        timer->start(5000);
    }

    ~MainWindow() override {
        stopForceHost();
        stopCapture();
        joinWorkerThreads();
    }

private:
    std::atomic<GameKind> game_{GameKind::Unknown};
    QLabel* gameLabel_{};
    QPushButton* detectButton_{};
    QComboBox* adapters_{};
    QPushButton *refreshButton_{}, *startButton_{}, *stopButton_{}, *memNickButton_{};
    QPushButton *blockButton_{}, *unblockButton_{}, *exportButton_{};
    QPushButton *forceHostButton_{}, *scanButton_{}, *clearLogButton_{};
    QLineEdit *search_{}, *processNameEdit_{}, *offsetEdit_{}, *patternEdit_{};
    QSpinBox* forceValueSpin_{};
    QCheckBox *usePointerPlus12_{}, *verbosePacketLog_{};
    QLabel *status_{}, *forceHostStatus_{};
    QTableWidget* table_{};
    QPlainTextEdit* logView_{};

    std::mutex pcapMutex_;
    pcap_t* captureHandle_{};
    std::thread captureThread_;
    std::atomic_bool running_{false};
    std::atomic_bool scanBusy_{false};
    std::atomic_bool memScanBusy_{false};
    std::thread scanThread_;
    std::thread memScanThread_;

    QSet<QString> blocked_;
    QMap<QString, EndpointStats> stats_;
    QStringList memoryNicks_;
    QStringList networkNicks_;

    std::atomic_bool forceHostRunning_{false};
    std::thread forceHostThread_;
    std::atomic<uintptr_t> resolvedAddress_{0};

    void appendLog(const QString& line) {
        if (!logView_)
            return;
        const QString ts = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
        logView_->appendPlainText(QStringLiteral("[%1] %2").arg(ts, line));
    }

    void joinWorkerThreads() {
        if (scanThread_.joinable())
            scanThread_.join();
        if (memScanThread_.joinable())
            memScanThread_.join();
    }

    void applyBpfFilter() {
        std::lock_guard<std::mutex> lock(pcapMutex_);
        if (!captureHandle_)
            return;
        bpf_program filter{};
        const char* expr = bpfForGame(game_.load());
        if (pcap_compile(captureHandle_, &filter, expr, 1, PCAP_NETMASK_UNKNOWN) == 0) {
            pcap_setfilter(captureHandle_, &filter);
            pcap_freecode(&filter);
            appendLog(QStringLiteral("Filtro BPF aplicado: %1").arg(QString::fromLatin1(expr)));
        } else {
            appendLog(QStringLiteral("Falha ao compilar BPF: %1")
                          .arg(QString::fromLocal8Bit(pcap_geterr(captureHandle_))));
        }
    }

    void detectAndApplyGame(bool updateInputs) {
        QString proc;
        const GameKind previous = game_.load();
        const GameKind detected = detectGame(&proc);
        game_.store(detected);

        if (detected == GameKind::MW2) {
            gameLabel_->setText(QStringLiteral("Jogo: MW2 (iw4mp.exe) | portas 28960+ / 27014-27016 / 30000+"));
            if (updateInputs || previous == GameKind::Unknown) {
                processNameEdit_->setText(QStringLiteral("iw4mp.exe"));
                patternEdit_->setText(defaultAobFor(GameKind::MW2));
            }
        } else if (detected == GameKind::MW3) {
            gameLabel_->setText(QStringLiteral("Jogo: MW3 (iw5mp.exe) | portas 3074 / 27014-27036 / 30000+"));
            if (updateInputs || previous == GameKind::Unknown) {
                processNameEdit_->setText(QStringLiteral("iw5mp.exe"));
                patternEdit_->setText(defaultAobFor(GameKind::MW3));
            }
        } else {
            gameLabel_->setText(QStringLiteral("Jogo: nao detectado - abra MW2 ou MW3"));
        }

        if (previous != detected && detected != GameKind::Unknown)
            appendLog(QStringLiteral("Processo detectado: %1").arg(proc));

        if (running_.load() && previous != detected)
            applyBpfFilter();

        status_->setText(detected == GameKind::Unknown
                             ? QStringLiteral("Aguardando iw4mp.exe ou iw5mp.exe...")
                             : QStringLiteral("Jogo detectado: %1").arg(proc));
    }

    void loadAdapters() {
        adapters_->clear();
        char errbuf[PCAP_ERRBUF_SIZE]{};
        pcap_if_t* all = nullptr;
        if (pcap_findalldevs(&all, errbuf) == -1) {
            const QString err = QString::fromLocal8Bit(errbuf);
            status_->setText(err);
            appendLog(QStringLiteral("Erro Npcap pcap_findalldevs: %1").arg(err));
            return;
        }

        int bestIdx = -1;
        int bestScore = -9999;
        for (pcap_if_t* d = all; d; d = d->next) {
            const QString desc = d->description ? QString::fromLocal8Bit(d->description)
                                                : QString::fromLocal8Bit(d->name);
            const int sc = scoreAdapter(d);
            const QString display = hasUsableIpv4(d)
                                        ? QStringLiteral("%1 [IPv4 ativo]").arg(desc)
                                        : desc;
            adapters_->addItem(display, QString::fromLocal8Bit(d->name));
            const int curIdx = adapters_->count() - 1;
            if (sc > bestScore) {
                bestScore = sc;
                bestIdx = curIdx;
            }
        }
        pcap_freealldevs(all);

        if (bestIdx >= 0) {
            adapters_->setCurrentIndex(bestIdx);
            appendLog(QStringLiteral("Interface selecionada automaticamente: %1 (score=%2)")
                          .arg(adapters_->currentText())
                          .arg(bestScore));
        }
        status_->setText(QStringLiteral("%1 interface(s)").arg(adapters_->count()));
        appendLog(QStringLiteral("Interfaces carregadas: %1").arg(adapters_->count()));
    }

    void startCapture() {
        if (running_)
            return;
        if (adapters_->currentIndex() < 0) {
            QMessageBox::warning(this, QStringLiteral("Npcap"), QStringLiteral("Sem interface."));
            return;
        }
        const QByteArray device = adapters_->currentData().toString().toLocal8Bit();
        char errbuf[PCAP_ERRBUF_SIZE]{};

        {
            std::lock_guard<std::mutex> lock(pcapMutex_);
            captureHandle_ = pcap_open_live(device.constData(), 65536, 1, 1000, errbuf);
            if (!captureHandle_) {
                const QString err = QString::fromLocal8Bit(errbuf);
                appendLog(QStringLiteral("Erro ao abrir interface: %1").arg(err));
                QMessageBox::critical(this, QStringLiteral("Erro"), err);
                return;
            }
        }

        applyBpfFilter();
        running_ = true;
        startButton_->setEnabled(false);
        stopButton_->setEnabled(true);
        adapters_->setEnabled(false);
        status_->setText(QStringLiteral("Capturando..."));
        appendLog(QStringLiteral("Captura iniciada em: %1").arg(adapters_->currentText()));

        QPointer<MainWindow> self(this);
        captureThread_ = std::thread([this, self] {
            while (running_) {
                pcap_pkthdr* header = nullptr;
                const u_char* packet = nullptr;
                int r = 0;
                {
                    std::lock_guard<std::mutex> lock(pcapMutex_);
                    if (!captureHandle_)
                        break;
                    r = pcap_next_ex(captureHandle_, &header, &packet);
                }
                if (r == 1 && header && packet)
                    processPacket(header, packet, self);
                else if (r == -1 || r == -2)
                    break;
            }
        });
    }

    void stopCapture() {
        if (!running_ && !captureThread_.joinable())
            return;
        running_ = false;
        {
            std::lock_guard<std::mutex> lock(pcapMutex_);
            if (captureHandle_)
                pcap_breakloop(captureHandle_);
        }
        if (captureThread_.joinable())
            captureThread_.join();
        {
            std::lock_guard<std::mutex> lock(pcapMutex_);
            if (captureHandle_) {
                pcap_close(captureHandle_);
                captureHandle_ = nullptr;
            }
        }
        if (startButton_)
            startButton_->setEnabled(true);
        if (stopButton_)
            stopButton_->setEnabled(false);
        if (adapters_)
            adapters_->setEnabled(true);
        if (status_)
            status_->setText(QStringLiteral("Captura parada."));
        appendLog(QStringLiteral("Captura parada."));
    }

    void processPacket(const pcap_pkthdr* header, const u_char* packet, QPointer<MainWindow> self) {
        if (!header || !packet || header->caplen < 42)
            return;
        if (qFromBigEndian<quint16>(packet + 12) != 0x0800)
            return;
        const u_char* ip = packet + 14;
        if ((ip[0] >> 4) != 4 || ip[9] != 17)
            return;
        const int ihl = int(ip[0] & 0x0f) * 4;
        if (ihl < 20 || header->caplen < unsigned(14 + ihl + 8))
            return;
        if (qFromBigEndian<quint16>(ip + 6) & 0x3fff)
            return;

        const GameKind activeGame = game_.load();
        const u_char* udp = ip + ihl;
        const quint16 srcPort = qFromBigEndian<quint16>(udp);
        const quint16 dstPort = qFromBigEndian<quint16>(udp + 2);
        const bool srcGame = isTargetPort(srcPort, activeGame);
        const bool dstGame = isTargetPort(dstPort, activeGame);
        if (srcGame == dstGame)
            return;

        const QString srcIp = ipv4String(ip + 12);
        const QString dstIp = ipv4String(ip + 16);
        const QString remoteIp = srcGame ? dstIp : srcIp;
        const quint16 remotePort = srcGame ? dstPort : srcPort;
        const bool outgoing = srcGame;

        const int payOff = 14 + ihl + 8;
        const int payLen = int(header->caplen) - payOff;
        QMap<QString, QString> ipToNick;
        QStringList payloadNicks;
        PartySnapshot snap;
        bool parsedParty = false;

        if (payLen >= 16) {
            parsedParty = parsePartystatePayload(packet + payOff, payLen, &snap);
            if (parsedParty) {
                for (const PartyPlayerInfo& pl : snap.players) {
                    if (!pl.externalIp.isEmpty() && pl.externalIp != QLatin1String("0.0.0.0"))
                        ipToNick[pl.externalIp] = pl.name;
                    if (!pl.internalIp.isEmpty() && pl.internalIp != QLatin1String("0.0.0.0"))
                        ipToNick[pl.internalIp] = pl.name;
                }
            } else {
                payloadNicks = scanGamertagsInPayload(packet + payOff, payLen);
            }
        }

        const QString time = QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
        if (!self)
            return;

        const QString nick = ipToNick.value(remoteIp);

        QMetaObject::invokeMethod(self, [self, remoteIp, remotePort, outgoing, time, nick,
                                         ipToNick, payloadNicks, parsedParty, snap, payLen] {
            if (!self)
                return;
            if (parsedParty && self->verbosePacketLog_->isChecked()) {
                self->appendLog(QStringLiteral("partystate (%1 jogador(es)) | host %2:%3")
                                    .arg(snap.playerCount)
                                    .arg(snap.hostIp)
                                    .arg(snap.hostPort));
            }
            self->noteNetworkNicks(payloadNicks, remoteIp, payLen);
            self->upsertRow(remoteIp, remotePort, outgoing, time, nick);
            if (nick.isEmpty() && ipToNick.isEmpty() && payloadNicks.size() == 1)
                self->applyNickToIp(remoteIp, payloadNicks.first());
            for (auto it = ipToNick.constBegin(); it != ipToNick.constEnd(); ++it) {
                if (it.key() == remoteIp)
                    continue;
                self->applyNickToIp(it.key(), it.value());
            }
        }, Qt::QueuedConnection);
    }

    void noteNetworkNicks(const QStringList& nicks, const QString& remoteIp, int payLen) {
        for (const QString& n : nicks) {
            if (!networkNicks_.contains(n)) {
                networkNicks_.append(n);
                if (verbosePacketLog_->isChecked())
                    appendLog(QStringLiteral("Gamertag no payload (%1 bytes de %2): %3")
                                  .arg(payLen)
                                  .arg(remoteIp)
                                  .arg(n));
            }
        }
    }

    void upsertRow(const QString& ip, quint16 port, bool outgoing,
                   const QString& time, const QString& nick) {
        const QString portStr = QString::number(port);
        const QString key = ip + QLatin1Char(':') + portStr;
        EndpointStats& st = stats_[key];
        if (outgoing)
            ++st.packetsOut;
        else
            ++st.packetsIn;
        st.lastSeen = time;
        if (!nick.isEmpty() && isPlausibleNick(nick))
            st.nick = nick;

        int row = -1;
        for (int i = 0; i < table_->rowCount(); ++i) {
            if (table_->item(i, 1) && table_->item(i, 2) &&
                table_->item(i, 1)->text() == ip && table_->item(i, 2)->text() == portStr) {
                row = i;
                break;
            }
        }
        const bool sortOn = table_->isSortingEnabled();
        table_->setSortingEnabled(false);
        if (row < 0) {
            row = table_->rowCount();
            table_->insertRow(row);
        }

        QString dir = QStringLiteral("Entrada");
        if (st.packetsIn && st.packetsOut)
            dir = QStringLiteral("Bidirecional");
        else if (st.packetsOut)
            dir = QStringLiteral("Saida");

        const quint64 totalPackets = st.packetsIn + st.packetsOut;
        const QString pktLabel = QStringLiteral("%1 / %2").arg(st.packetsIn).arg(st.packetsOut);
        const QString statusLabel = blocked_.contains(ip) ? QStringLiteral("Bloqueado") : QStringLiteral("Observado");

        const QString textValues[] = {
            st.nick.isEmpty() ? QStringLiteral("-") : st.nick,
            ip, portStr, pktLabel, dir, statusLabel, time
        };

        for (int c = 0; c < 7; ++c) {
            if (c == 2) {
                table_->setItem(row, c, new NumericTableWidgetItem(portStr, port));
            } else if (c == 3) {
                table_->setItem(row, c, new NumericTableWidgetItem(pktLabel, totalPackets));
            } else {
                if (!table_->item(row, c))
                    table_->setItem(row, c, new QTableWidgetItem());
                table_->item(row, c)->setText(textValues[c]);
            }
        }
        table_->setSortingEnabled(sortOn);
        filterRows();

        int nicks = 0;
        for (auto it = stats_.cbegin(); it != stats_.cend(); ++it)
            if (!it.value().nick.isEmpty())
                ++nicks;
        status_->setText(QStringLiteral("Endpoints: %1 | Nicks rede: %2 | Nicks memoria: %3 | Nicks payload: %4")
                             .arg(table_->rowCount())
                             .arg(nicks)
                             .arg(memoryNicks_.size())
                             .arg(networkNicks_.size()));
    }

    void applyNickToIp(const QString& ip, const QString& nick) {
        if (ip.isEmpty() || nick.isEmpty())
            return;
        for (auto it = stats_.begin(); it != stats_.end(); ++it) {
            if (it.key().startsWith(ip + QLatin1Char(':')))
                it.value().nick = nick;
        }
        for (int i = 0; i < table_->rowCount(); ++i) {
            if (table_->item(i, 1) && table_->item(i, 1)->text() == ip) {
                if (!table_->item(i, 0))
                    table_->setItem(i, 0, new QTableWidgetItem());
                table_->item(i, 0)->setText(nick);
            }
        }
    }

    void readNicksFromMemory() {
        if (memScanBusy_.exchange(true))
            return;
        const QString proc = processNameEdit_->text().trimmed();
        const DWORD pid = findProcessIdByName(proc);
        if (!pid) {
            memScanBusy_ = false;
            QMessageBox::warning(this, QStringLiteral("Memoria"),
                                 QStringLiteral("Processo nao encontrado. Abra o jogo."));
            return;
        }

        if (memScanThread_.joinable())
            memScanThread_.join();

        memNickButton_->setEnabled(false);
        status_->setText(QStringLiteral("Varrendo memoria em segundo plano..."));
        appendLog(QStringLiteral("Iniciando varredura de nicks na memoria (PID %1)...").arg(pid));
        QPointer<MainWindow> self(this);

        memScanThread_ = std::thread([this, self, pid] {
            const QStringList found = scanProcessForNicks(pid);
            QMetaObject::invokeMethod(self, [self, found] {
                if (!self)
                    return;
                self->memScanBusy_ = false;
                self->memNickButton_->setEnabled(true);
                self->memoryNicks_ = found;

                if (found.isEmpty()) {
                    self->status_->setText(QStringLiteral("Nenhum nick encontrado na memoria."));
                    self->appendLog(QStringLiteral("Varredura concluida: nenhum nick plausivel encontrado."));
                    QMessageBox::information(
                        self, QStringLiteral("Memoria"),
                        QStringLiteral("Nenhum nick plausivel encontrado.\n"
                                       "Entre em um lobby/party e tente de novo (Admin)."));
                    return;
                }

                QString msg = QStringLiteral("Nicks encontrados na memoria (%1):\n").arg(found.size());
                for (const QString& n : found)
                    msg += QStringLiteral(" - ") + n + QLatin1Char('\n');
                self->status_->setText(QStringLiteral("Nicks memoria: %1").arg(found.size()));
                self->appendLog(QStringLiteral("Varredura concluida: %1 nick(s) encontrado(s).").arg(found.size()));
                QMessageBox::information(self, QStringLiteral("Nicks (memoria)"), msg);
            }, Qt::QueuedConnection);
        });
    }

    QString selectedIp() const {
        const auto rows = table_->selectionModel()->selectedRows();
        if (rows.isEmpty() || !table_->item(rows.first().row(), 1))
            return {};
        return table_->item(rows.first().row(), 1)->text();
    }

    void refreshIpStatusInTable(const QString& ip) {
        const QString statusText = blocked_.contains(ip)
                                       ? QStringLiteral("Bloqueado")
                                       : QStringLiteral("Observado");
        for (int i = 0; i < table_->rowCount(); ++i) {
            if (table_->item(i, 1) && table_->item(i, 1)->text() == ip) {
                if (!table_->item(i, 5))
                    table_->setItem(i, 5, new QTableWidgetItem());
                table_->item(i, 5)->setText(statusText);
            }
        }
    }

    void changeFirewall(bool block) {
        const QString ip = selectedIp();
        if (ip.isEmpty()) {
            QMessageBox::information(this, QStringLiteral("Firewall"), QStringLiteral("Selecione uma linha."));
            return;
        }
        if (!isRunningElevated()) {
            QMessageBox::warning(this, QStringLiteral("Firewall"),
                                 QStringLiteral("Execute o aplicativo como Administrador para alterar regras do Firewall."));
            return;
        }

        const QString ruleIn = sanitizeFirewallRuleName(QStringLiteral("MWLobbyAdmin_Block_In_%1").arg(ip));
        const QString ruleOut = sanitizeFirewallRuleName(QStringLiteral("MWLobbyAdmin_Block_Out_%1").arg(ip));

        QProcess::execute(QStringLiteral("netsh"),
                          {QStringLiteral("advfirewall"), QStringLiteral("firewall"),
                           QStringLiteral("delete"), QStringLiteral("rule"),
                           QStringLiteral("name=%1").arg(ruleIn)});
        QProcess::execute(QStringLiteral("netsh"),
                          {QStringLiteral("advfirewall"), QStringLiteral("firewall"),
                           QStringLiteral("delete"), QStringLiteral("rule"),
                           QStringLiteral("name=%1").arg(ruleOut)});

        if (block) {
            const QStringList baseAdd = {
                QStringLiteral("advfirewall"), QStringLiteral("firewall"),
                QStringLiteral("add"), QStringLiteral("rule"),
                QStringLiteral("action=block"),
                QStringLiteral("remoteip=%1").arg(ip),
                QStringLiteral("enable=yes")
            };

            QProcess pIn;
            QStringList argsIn = baseAdd;
            argsIn << QStringLiteral("name=%1").arg(ruleIn) << QStringLiteral("dir=in");
            pIn.start(QStringLiteral("netsh"), argsIn);
            pIn.waitForFinished(10000);

            QProcess pOut;
            QStringList argsOut = baseAdd;
            argsOut << QStringLiteral("name=%1").arg(ruleOut) << QStringLiteral("dir=out");
            pOut.start(QStringLiteral("netsh"), argsOut);
            pOut.waitForFinished(10000);

            if (pIn.exitCode() != 0 || pOut.exitCode() != 0) {
                appendLog(QStringLiteral("Erro ao aplicar regras netsh para IP %1").arg(ip));
                QMessageBox::warning(this, QStringLiteral("Firewall"),
                                     QStringLiteral("Falha ao aplicar regra de firewall."));
                return;
            }
            blocked_.insert(ip);
            appendLog(QStringLiteral("Firewall: IP %1 bloqueado (entrada/saida).").arg(ip));
        } else {
            blocked_.remove(ip);
            appendLog(QStringLiteral("Firewall: IP %1 desbloqueado.").arg(ip));
        }

        refreshIpStatusInTable(ip);
        filterRows();
        status_->setText(block
                             ? QStringLiteral("IP %1 bloqueado (entrada e saida).").arg(ip)
                             : QStringLiteral("IP %1 desbloqueado.").arg(ip));
    }

    void exportCsv() {
        const QString path = QFileDialog::getSaveFileName(
            this, QStringLiteral("CSV"), QStringLiteral("mw-lobby-endpoints.csv"),
            QStringLiteral("CSV (*.csv)"));
        if (path.isEmpty())
            return;
        QFile f(path);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Text))
            return;
        QTextStream out(&f);
        out << "Nick,IP,Porta,PacotesInOut,Direcao,Status,Ultima\n";
        for (int r = 0; r < table_->rowCount(); ++r) {
            QStringList cols;
            for (int c = 0; c < 7; ++c) {
                const QString v = table_->item(r, c) ? table_->item(r, c)->text() : QString();
                cols << QStringLiteral("\"%1\"").arg(QString(v).replace(QLatin1Char('"'), QStringLiteral("\"\"")));
            }
            out << cols.join(QLatin1Char(',')) << "\n";
        }
        appendLog(QStringLiteral("CSV exportado para: %1").arg(path));
    }

    void filterRows() {
        const QString term = search_->text().trimmed();
        for (int r = 0; r < table_->rowCount(); ++r) {
            bool ok = term.isEmpty();
            for (int c = 0; c < 7 && !ok; ++c)
                if (table_->item(r, c))
                    ok = table_->item(r, c)->text().contains(term, Qt::CaseInsensitive);
            table_->setRowHidden(r, !ok);
        }
    }

    uintptr_t parseManualOffset() const {
        QString s = offsetEdit_->text().trimmed();
        if (s.startsWith(QLatin1String("0x"), Qt::CaseInsensitive))
            s = s.mid(2);
        bool ok = false;
        const quint64 v = s.toULongLong(&ok, 16);
        return ok ? static_cast<uintptr_t>(v) : 0;
    }

    void runPatternScan() {
        if (scanBusy_.exchange(true))
            return;
        const QString proc = processNameEdit_->text().trimmed();
        const DWORD pid = findProcessIdByName(proc);
        if (!pid) {
            scanBusy_ = false;
            QMessageBox::warning(this, QStringLiteral("Scan"), QStringLiteral("Processo nao encontrado."));
            return;
        }
        const std::vector<int> pattern = parsePattern(patternEdit_->text());
        if (pattern.empty()) {
            scanBusy_ = false;
            QMessageBox::warning(this, QStringLiteral("Scan"),
                                 QStringLiteral("Pattern vazio/invalido. Use bytes hex e ??."));
            return;
        }

        if (scanThread_.joinable())
            scanThread_.join();

        const bool is64 = isProcess64Bit(pid);
        scanButton_->setEnabled(false);
        forceHostStatus_->setText(QStringLiteral("Escaneando em segundo plano..."));
        appendLog(QStringLiteral("Iniciando scan AOB em %1 (PID %2, %3-bit)...")
                      .arg(proc)
                      .arg(pid)
                      .arg(is64 ? 64 : 32));
        QPointer<MainWindow> self(this);

        scanThread_ = std::thread([this, self, pid, is64, pattern] {
            uintptr_t modBase = 0;
            const uintptr_t found = scanProcessReadable(pid, pattern, &modBase);
            const auto globals = found ? resolveRipGlobalsNear(pid, found, is64) : std::vector<ResolvedGlobal>{};
            std::vector<std::pair<uintptr_t, uintptr_t>> resolvedWithTarget;
            for (const auto& g : globals) {
                uintptr_t pointed = 0;
                readProcessPointer(pid, g.globalVa, &pointed, is64);
                resolvedWithTarget.push_back({g.globalVa, pointed});
            }

            QMetaObject::invokeMethod(self, [self, pid, is64, modBase, found, resolvedWithTarget] {
                if (!self)
                    return;
                self->scanBusy_ = false;
                self->scanButton_->setEnabled(true);

                if (!found) {
                    self->forceHostStatus_->setText(QStringLiteral("Pattern nao encontrado"));
                    self->appendLog(QStringLiteral("Scan AOB falhou (base 0x%1).").arg(modBase, 0, 16));
                    QMessageBox::warning(self, QStringLiteral("Scan"),
                                         QStringLiteral("AOB nao encontrado. Base=0x%1").arg(modBase, 0, 16));
                    return;
                }

                uintptr_t chosen = found;
                QStringList lines;
                if (!resolvedWithTarget.empty()) {
                    chosen = resolvedWithTarget.front().first;
                    for (const auto& item : resolvedWithTarget) {
                        const QString extra = item.second
                                                  ? QStringLiteral(" -> *0x%1").arg(item.second, 0, 16)
                                                  : QString();
                        lines << QStringLiteral("0x%1%2").arg(item.first, 0, 16).arg(extra);
                    }
                    self->offsetEdit_->setText(QString::number(chosen, 16));
                }

                self->resolvedAddress_ = chosen;
                self->forceHostStatus_->setText(
                    QStringLiteral("PID %1 | %2-bit | alvo 0x%3")
                        .arg(pid)
                        .arg(is64 ? 64 : 32)
                        .arg(chosen, 0, 16));
                self->appendLog(QStringLiteral("Scan OK: hit 0x%1 | alvo 0x%2 | candidatos RIP: %3")
                                    .arg(found, 0, 16)
                                    .arg(chosen, 0, 16)
                                    .arg(lines.isEmpty() ? QStringLiteral("nenhum") : lines.join(QStringLiteral(", "))));
                QMessageBox::information(
                    self, QStringLiteral("Scan OK"),
                    QStringLiteral("Hit 0x%1\nAlvo 0x%2\n%3")
                        .arg(found, 0, 16)
                        .arg(chosen, 0, 16)
                        .arg(lines.isEmpty() ? QStringLiteral("(sem global RIP)") : lines.join(QStringLiteral("\n"))));
            }, Qt::QueuedConnection);
        });
    }

    void startForceHost() {
        const QString proc = processNameEdit_->text().trimmed();
        const DWORD pid = findProcessIdByName(proc);
        if (!pid) {
            forceHostButton_->setChecked(false);
            QMessageBox::warning(this, QStringLiteral("Force Host"), QStringLiteral("Processo nao encontrado."));
            return;
        }
        const bool is64 = isProcess64Bit(pid);
        const uintptr_t manual = parseManualOffset();
        uintptr_t target = manual ? manual : resolvedAddress_.load();
        if (manual)
            resolvedAddress_.store(manual);

        if (!target) {
            forceHostButton_->setChecked(false);
            QMessageBox::warning(this, QStringLiteral("Force Host"),
                                 QStringLiteral("Sem endereco. Informe um offset ou rode Escanear pattern antes."));
            return;
        }
        HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
        if (!h) {
            forceHostButton_->setChecked(false);
            QMessageBox::warning(this, QStringLiteral("Force Host"),
                                 QStringLiteral("Sem permissao. Execute como Admin."));
            return;
        }
        CloseHandle(h);

        forceHostRunning_ = true;
        forceHostButton_->setText(QStringLiteral("Desativar Force Host"));
        const quint32 value = static_cast<quint32>(forceValueSpin_->value());
        const bool plus12 = usePointerPlus12_->isChecked();
        forceHostStatus_->setText(
            QStringLiteral("Ativo | PID %1 | @ 0x%2 | val %3 | %4")
                .arg(pid)
                .arg(target, 0, 16)
                .arg(value)
                .arg(plus12 ? QStringLiteral("ptr+12") : QStringLiteral("dvar*")));
        appendLog(QStringLiteral("Force Host ativado em %1 @ 0x%2 (valor=%3, modo=%4)")
                      .arg(proc)
                      .arg(target, 0, 16)
                      .arg(value)
                      .arg(plus12 ? QStringLiteral("ptr+12") : QStringLiteral("dvar*")));

        const QString nameCopy = proc;
        const uintptr_t addrCopy = target;
        QPointer<MainWindow> self(this);
        forceHostThread_ = std::thread([this, self, nameCopy, addrCopy, value, plus12, is64] {
            bool loggedInvalidPtr = false;
            while (forceHostRunning_) {
                const DWORD curPid = findProcessIdByName(nameCopy);
                if (curPid) {
                    HANDLE procHandle = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
                                                    FALSE, curPid);
                    if (procHandle) {
                        uintptr_t ptr = 0;
                        if (plus12) {
                            if (readProcessPointer(curPid, addrCopy, &ptr, is64) && isRegionWritable(procHandle, ptr + 12, sizeof(value)))
                                writeProcessUInt32(curPid, ptr + 12, value);
                        } else if (is64) {
                            if (readProcessPointer(curPid, addrCopy, &ptr, true) && isValidUserAddress64(ptr)) {
                                quint32 confirmed = 0;
                                const bool ok = applyDvarForceHost64(procHandle, ptr, value, &confirmed);
                                if (!ok && !loggedInvalidPtr && self) {
                                    loggedInvalidPtr = true;
                                    QMetaObject::invokeMethod(self, [self, ptr, confirmed, value] {
                                        if (self)
                                            self->appendLog(QStringLiteral("Aviso Force Host: *dvar=0x%1 (lido=%2, esperado=%3)")
                                                                .arg(ptr, 0, 16)
                                                                .arg(confirmed)
                                                                .arg(value));
                                    }, Qt::QueuedConnection);
                                }
                            } else if (isRegionWritable(procHandle, addrCopy, sizeof(value))) {
                                writeProcessUInt32(curPid, addrCopy, value);
                            }
                        } else if (isRegionWritable(procHandle, addrCopy, sizeof(value))) {
                            writeProcessUInt32(curPid, addrCopy, value);
                        }
                        CloseHandle(procHandle);
                    }
                }
                for (int i = 0; i < 10 && forceHostRunning_; ++i)
                    Sleep(50);
            }
        });
    }

    void stopForceHost() {
        const bool wasRunning = forceHostRunning_.exchange(false);
        if (forceHostThread_.joinable())
            forceHostThread_.join();
        if (forceHostButton_) {
            forceHostButton_->setChecked(false);
            forceHostButton_->setText(QStringLiteral("Ativar Force Host"));
        }
        if (forceHostStatus_)
            forceHostStatus_->setText(QStringLiteral("Inativo"));
        if (wasRunning)
            appendLog(QStringLiteral("Force Host desativado."));
    }
};

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    MainWindow w;
    w.show();
    return app.exec();
}
