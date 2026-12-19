import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Camera,
  CheckCircle2,
  Download,
  File as FileIcon,
  FileUp,
  ImageUp,
  Moon,
  QrCode,
  Radio,
  RotateCcw,
  Sun,
  Trash2,
  AlertCircle,
  Copy,
  Check,
} from 'lucide-react';
import {
  LocalShareReceiver,
  LocalShareSender,
  buildLocalShareUrl,
  formatBytes,
  generateSessionCredentials,
  parseLocalShareQR,
  triggerFileDownload,
  type FileMetadata,
  type LocalShareQRPayload,
  type PeerProgressState,
  type PeerTransferStatus,
  type ReceivedFileResult,
  type TransportMode,
} from './lib/localshare';
import {
  captureAndSaveQRCard,
  decodeQRFromImageFile,
  renderQRCodeToCanvas,
} from './lib/qrTools';
import { QrScannerModal } from './components/QrScannerModal';

interface ReceiveState {
  active: boolean;
  status: PeerTransferStatus;
  message: string;
  fileInfo?: FileMetadata;
  senderDeviceName?: string;
  bytesTransferred: number;
  totalBytes: number;
  speedBps: number;
  transportMode: TransportMode;
  result?: ReceivedFileResult;
  error?: string;
}

export default function App() {
  // Default to Dark Mode as requested
  const [isDark, setIsDark] = useState<boolean>(() => {
    if (typeof window === 'undefined') return true;
    const saved = window.localStorage.getItem('truyen-tep-theme');
    if (saved === 'light') return false;
    return true;
  });

  // Sender state
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [filePreviewUrl, setFilePreviewUrl] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const [qrPayload, setQrPayload] = useState<LocalShareQRPayload | null>(null);
  const [qrUrl, setQrUrl] = useState<string | null>(null);
  const [sessionRegistered, setSessionRegistered] = useState(false);
  const [peers, setPeers] = useState<PeerProgressState[]>([]);
  const [senderPanelOpen, setSenderPanelOpen] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  // Feedback & modals
  const [notice, setNotice] = useState<{ type: 'info' | 'error' | 'success'; text: string } | null>(null);
  const [scannerOpen, setScannerOpen] = useState(false);

  // Receiver state
  const [receiveState, setReceiveState] = useState<ReceiveState>({
    active: false,
    status: 'waiting',
    message: '',
    bytesTransferred: 0,
    totalBytes: 0,
    speedBps: 0,
    transportMode: 'croc-p2p',
  });

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const qrImageInputRef = useRef<HTMLInputElement | null>(null);
  const qrCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const senderRef = useRef<LocalShareSender | null>(null);
  const receiverRef = useRef<LocalShareReceiver | null>(null);

  // Sync theme class on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (isDark) {
      root.classList.add('dark');
      window.localStorage.setItem('truyen-tep-theme', 'dark');
    } else {
      root.classList.remove('dark');
      window.localStorage.setItem('truyen-tep-theme', 'light');
    }
  }, [isDark]);

  // Clean up preview URL & active P2P sessions on unmount
  useEffect(() => {
    return () => {
      if (filePreviewUrl) URL.revokeObjectURL(filePreviewUrl);
      senderRef.current?.close();
      receiverRef.current?.close();
    };
  }, [filePreviewUrl]);

  // Render QR canvas whenever qrUrl updates
  useEffect(() => {
    if (!qrUrl || !qrCanvasRef.current) return;
    void renderQRCodeToCanvas(qrCanvasRef.current, qrUrl);
  }, [qrUrl]);

  const startReceivingFromPayload = useCallback((payload: LocalShareQRPayload) => {
    receiverRef.current?.close();
    setNotice(null);
    setReceiveState({
      active: true,
      status: 'handshaking',
      message: 'Đang kết nối bắt tay LocalShare P2P...',
      bytesTransferred: 0,
      totalBytes: 0,
      speedBps: 0,
      transportMode: 'croc-p2p',
    });

    const receiver = new LocalShareReceiver(payload, {
      onStatus: (state) => {
        setReceiveState((prev) => ({
          ...prev,
          active: true,
          status: state.status,
          message: state.message,
          fileInfo: state.fileInfo ?? prev.fileInfo,
          senderDeviceName: state.senderDeviceName ?? prev.senderDeviceName,
          bytesTransferred: state.bytesTransferred,
          totalBytes: state.totalBytes,
          speedBps: state.speedBps,
          transportMode: state.transportMode,
          error: undefined,
        }));
      },
      onCompleted: (result) => {
        setReceiveState((prev) => ({
          ...prev,
          active: true,
          status: 'completed',
          message: 'Đã Nhận File',
          result,
          bytesTransferred: result.size,
          totalBytes: result.size,
          error: undefined,
        }));
      },
      onError: (errMsg) => {
        setReceiveState((prev) => ({
          ...prev,
          active: true,
          status: 'error',
          message: errMsg,
          error: errMsg,
        }));
      },
    });

    receiverRef.current = receiver;
    receiver.start();
  }, []);

  // Auto-join if opened via scanned URL (?ls=...&t=...)
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const ls = params.get('ls');
    const t = params.get('t');
    if (ls && t) {
      // Clean URL without reloading so refresh doesn't retry stale session
      const cleanUrl = window.location.pathname;
      window.history.replaceState({}, '', cleanUrl);
      startReceivingFromPayload({ sessionId: ls, token: t });
    }
  }, [startReceivingFromPayload]);

  const handleLoadFile = (file: File) => {
    // Close any previous sharing session when picking a new file
    if (senderRef.current) {
      senderRef.current.close();
      senderRef.current = null;
    }
    if (filePreviewUrl) {
      URL.revokeObjectURL(filePreviewUrl);
      setFilePreviewUrl(null);
    }

    setSelectedFile(file);
    setQrPayload(null);
    setQrUrl(null);
    setSessionRegistered(false);
    setPeers([]);
    setSenderPanelOpen(false);
    setNotice(null);

    if (file.type.startsWith('image/')) {
      setFilePreviewUrl(URL.createObjectURL(file));
    }
  };

  const handleClearFile = () => {
    if (senderRef.current) {
      senderRef.current.close();
      senderRef.current = null;
    }
    if (filePreviewUrl) {
      URL.revokeObjectURL(filePreviewUrl);
      setFilePreviewUrl(null);
    }
    setSelectedFile(null);
    setQrPayload(null);
    setQrUrl(null);
    setSessionRegistered(false);
    setPeers([]);
    setSenderPanelOpen(false);
    setNotice(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleGenerateQR = () => {
    if (!selectedFile) {
      setNotice({
        type: 'error',
        text: 'Vui lòng nhấn Load File để chọn tập tin trước khi tạo mã QR Code.',
      });
      return;
    }

    setNotice(null);
    if (senderRef.current) {
      senderRef.current.close();
      senderRef.current = null;
    }

    const creds = generateSessionCredentials();
    const shareUrl = buildLocalShareUrl(creds);

    setQrPayload(creds);
    setQrUrl(shareUrl);
    setSessionRegistered(false);
    setPeers([]);
    setSenderPanelOpen(true);

    const sender = new LocalShareSender(selectedFile, creds, {
      onRegistered: () => {
        setSessionRegistered(true);
      },
      onPeerUpdate: (updatedPeers) => {
        setPeers(updatedPeers);
        if (updatedPeers.length > 0) {
          setSenderPanelOpen(true);
        }
      },
      onError: (errMsg) => {
        setNotice({ type: 'error', text: errMsg });
      },
    });

    senderRef.current = sender;
    sender.start();
  };

  const handleCaptureQR = () => {
    if (!qrPayload || !qrCanvasRef.current || !selectedFile) {
      setNotice({
        type: 'error',
        text: 'Chưa có mã QR Code để chụp. Hãy chọn tệp và nhấn Tạo Mã QR Code trước.',
      });
      return;
    }

    captureAndSaveQRCard(
      qrCanvasRef.current,
      selectedFile.name,
      selectedFile.size,
      qrPayload.sessionId
    );
    setNotice({
      type: 'success',
      text: `Đã lưu ảnh mã QR (Ma-QR-${qrPayload.sessionId}.png) vào thiết bị.`,
    });
  };

  const handleQrScanned = useCallback(
    (rawData: string) => {
      setScannerOpen(false);
      const parsed = parseLocalShareQR(rawData);
      if (!parsed) {
        setNotice({
          type: 'error',
          text: 'Mã QR vừa quét không phải mã LocalShare hợp lệ của Truyền Tệp.',
        });
        return;
      }
      startReceivingFromPayload(parsed);
    },
    [startReceivingFromPayload]
  );

  const handleLoadQRImage = async (file: File) => {
    setNotice(null);
    try {
      const decoded = await decodeQRFromImageFile(file);
      if (!decoded) {
        setNotice({
          type: 'error',
          text: 'Không tìm thấy mã QR hợp lệ trong ảnh vừa chọn. Hãy thử ảnh rõ nét hơn.',
        });
        return;
      }

      const parsed = parseLocalShareQR(decoded);
      if (!parsed) {
        setNotice({
          type: 'error',
          text: 'Ảnh QR này không thuộc phiên truyền tệp LocalShare hợp lệ.',
        });
        return;
      }

      startReceivingFromPayload(parsed);
    } catch {
      setNotice({
        type: 'error',
        text: 'Không thể đọc tệp ảnh mã QR. Vui lòng thử lại với ảnh PNG hoặc JPG.',
      });
    } finally {
      if (qrImageInputRef.current) {
        qrImageInputRef.current.value = '';
      }
    }
  };

  const handleCopyLink = async () => {
    if (!qrUrl) return;
    try {
      await navigator.clipboard.writeText(qrUrl);
      setCopiedLink(true);
      setTimeout(() => setCopiedLink(false), 2000);
    } catch {
      setNotice({ type: 'error', text: 'Không thể sao chép liên kết trên trình duyệt này.' });
    }
  };

  const receiveProgressPct =
    receiveState.totalBytes > 0
      ? Math.min(100, Math.round((receiveState.bytesTransferred / receiveState.totalBytes) * 100))
      : 0;

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900 dark:bg-[#090D16] dark:text-slate-100 transition-colors duration-200">
      {/* Top Bar: Left = Truyền Tệp, Right = Light/Dark Mode Toggle (Default Dark) */}
      <header className="sticky top-0 z-30 border-b border-slate-200/80 dark:border-slate-800/80 bg-white/85 dark:bg-[#090D16]/85 backdrop-blur-md">
        <div className="max-w-4xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-b from-blue-500 to-blue-700 text-white flex items-center justify-center shrink-0 border border-blue-400/60 shadow-[0_3px_0_#1e3a8a]">
              <Radio className="w-5 h-5" />
            </div>
            <h1 className="neon-title text-lg sm:text-xl font-bold tracking-tight whitespace-nowrap shrink-0">
              Truyền Tệp
            </h1>
          </div>

          <button
            type="button"
            onClick={() => setIsDark((prev) => !prev)}
            className="btn-3d-neutral min-h-[44px] px-3.5 py-2 rounded-xl bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-700 flex items-center gap-2 text-sm font-semibold transition-all whitespace-nowrap shrink-0 cursor-pointer"
            aria-label={isDark ? 'Chuyển sang chế độ sáng' : 'Chuyển sang chế độ tối'}
          >
            {isDark ? (
              <>
                <Sun className="w-4 h-4 text-amber-400" />
                <span>Sáng</span>
              </>
            ) : (
              <>
                <Moon className="w-4 h-4 text-blue-600" />
                <span>Tối</span>
              </>
            )}
          </button>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 w-full max-w-4xl mx-auto px-4 sm:px-6 py-6 sm:py-8 space-y-6">

        {/* Inline Notice Banner */}
        {notice && (
          <div
            role="status"
            className={`rounded-xl border px-4 py-3 text-sm flex items-start gap-2.5 ${
              notice.type === 'error'
                ? 'border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-900/60 dark:bg-rose-950/40 dark:text-rose-300'
                : notice.type === 'success'
                ? 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300'
                : 'border-blue-300 bg-blue-50 text-blue-800 dark:border-blue-900/60 dark:bg-blue-950/40 dark:text-blue-300'
            }`}
          >
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span className="flex-1">{notice.text}</span>
          </div>
        )}

        {/* 1. Primary Button: Load File */}
        <div>
          <input
            ref={fileInputRef}
            type="file"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) handleLoadFile(file);
            }}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="btn-3d-blue w-full min-h-[54px] px-6 py-3.5 rounded-xl bg-gradient-to-b from-blue-500 to-blue-600 hover:from-blue-400 hover:to-blue-600 text-white font-semibold text-base flex items-center justify-center gap-2.5 transition-all cursor-pointer whitespace-nowrap"
          >
            <FileUp className="w-5 h-5" />
            <span>Load File</span>
          </button>
        </div>

        {/* 2. Loaded File Display Frame (Directly below Load File button) */}
        <section
          aria-label="Khung hiển thị tập tin đã tải"
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setIsDragging(false);
            const dropped = e.dataTransfer.files?.[0];
            if (dropped) handleLoadFile(dropped);
          }}
          className={`card-3d rounded-2xl transition-all p-5 ${
            isDragging
              ? '!border-blue-500 bg-blue-50/70 dark:bg-blue-950/30'
              : 'bg-white dark:bg-[#111827]'
          }`}
        >
          {!selectedFile ? (
            <div className="py-6 flex flex-col items-center justify-center text-center">
              <div className="w-12 h-12 rounded-xl bg-slate-100 dark:bg-slate-800/80 text-slate-500 dark:text-slate-400 flex items-center justify-center mb-3">
                <FileIcon className="w-6 h-6" />
              </div>
              <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                Chưa có tập tin nào được chọn
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 max-w-md">
                Nhấn nút Load File phía trên hoặc kéo thả tập tin bất kỳ (ảnh, video, PDF, ZIP, APK...) vào khung này.
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-4">
                <div className="flex items-center gap-3.5 min-w-0">
                  {filePreviewUrl ? (
                    <img
                      src={filePreviewUrl}
                      alt={selectedFile.name}
                      className="w-14 h-14 rounded-xl object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                    />
                  ) : (
                    <div className="w-14 h-14 rounded-xl bg-blue-50 dark:bg-blue-950/60 border border-blue-200 dark:border-blue-900/50 text-blue-600 dark:text-blue-400 flex items-center justify-center shrink-0">
                      <FileIcon className="w-6 h-6" />
                    </div>
                  )}
                  <div className="min-w-0">
                    <p className="text-sm sm:text-base font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {selectedFile.name}
                    </p>
                    <p className="mt-1 text-xs font-mono-tabular text-slate-500 dark:text-slate-400 truncate">
                      {formatBytes(selectedFile.size)} · {selectedFile.type || 'Tệp nhị phân'} · Sẵn sàng
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="btn-3d-neutral min-h-[40px] px-3 rounded-xl bg-white dark:bg-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 flex items-center gap-1.5 transition-all whitespace-nowrap cursor-pointer"
                    title="Chọn tệp khác"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    <span className="hidden sm:inline">Đổi tệp</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleClearFile}
                    className="btn-3d-neutral min-h-[40px] min-w-[40px] flex items-center justify-center rounded-xl bg-white dark:bg-slate-800 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40 transition-all cursor-pointer"
                    title="Xóa tệp đã chọn"
                    aria-label="Xóa tệp đã chọn"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            </div>
          )}
        </section>

        {/* 3. Button: Tạo Mã QR Code */}
        <div>
          <button
            type="button"
            onClick={handleGenerateQR}
            className={`w-full min-h-[54px] px-6 py-3.5 rounded-xl font-semibold text-base flex items-center justify-center gap-2.5 transition-all whitespace-nowrap cursor-pointer ${
              selectedFile
                ? 'btn-3d-emerald bg-gradient-to-b from-emerald-500 to-emerald-600 hover:from-emerald-400 hover:to-emerald-600 text-white'
                : 'btn-3d-neutral bg-slate-100 text-slate-600 hover:bg-slate-200/80 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700'
            }`}
          >
            <QrCode className="w-5 h-5" />
            <span>Tạo Mã QR Code</span>
          </button>
        </div>

        {/* 4. Generated QR Code Display Frame */}
        <section
          aria-label="Khung hiển thị mã QR Code"
          className="card-3d rounded-2xl bg-white dark:bg-[#111827] p-5 sm:p-6"
        >
          {!qrUrl || !qrPayload ? (
            <div className="py-10 flex flex-col items-center justify-center text-center">
              <div className="w-16 h-16 rounded-2xl border border-dashed border-slate-300 dark:border-slate-700 text-slate-400 dark:text-slate-500 flex items-center justify-center mb-3">
                <QrCode className="w-8 h-8" />
              </div>
              <p className="text-sm font-medium text-slate-800 dark:text-slate-200 leading-relaxed max-w-md">
                Nơi Hiện Mã QR Nếu Bạn Chép Về Máy Nhấn Chụp , Nếu Scan Thì Nhấn Nút Scan , Có Ảnh QR Thì Nhấn Load
              </p>
            </div>
          ) : (
            <div className="flex flex-col items-center text-center">
              <div className="p-3.5 rounded-2xl bg-white border border-slate-200 shadow-sm">
                <canvas
                  ref={qrCanvasRef}
                  className="block w-[220px] h-[220px] sm:w-[260px] sm:h-[260px]"
                />
              </div>

              <div className="mt-4 space-y-1">
                <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Phiên LocalShare: <span className="font-mono-tabular text-blue-600 dark:text-blue-400">{qrPayload.sessionId}</span>
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {sessionRegistered
                    ? 'Đã sẵn sàng bắt tay P2P — mã QR giữ hiệu lực cho đến khi tải lại trang.'
                    : 'Đang kết nối mạng LocalShare P2P...'}
                </p>
              </div>

              <button
                type="button"
                onClick={handleCopyLink}
                className="btn-3d-neutral mt-3 min-h-[40px] px-3.5 py-1.5 rounded-xl bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 flex items-center gap-1.5 transition-all whitespace-nowrap cursor-pointer"
              >
                {copiedLink ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-500" />
                    <span>Đã sao chép liên kết</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Sao chép liên kết phiên</span>
                  </>
                )}
              </button>
            </div>
          )}
        </section>

        {/* 5. Side-by-Side Action Buttons: Chụp Mã QR | Scan Mã QR | Load Mã QR */}
        <div className="grid grid-cols-1 min-[400px]:grid-cols-3 gap-3.5">
          {/* Chụp Mã QR */}
          <button
            type="button"
            onClick={handleCaptureQR}
            className={`btn-3d-neutral min-h-[50px] px-3 py-3 rounded-xl font-semibold text-sm flex items-center justify-center gap-2 transition-all whitespace-nowrap cursor-pointer ${
              qrPayload
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-700'
                : 'bg-slate-100 dark:bg-slate-900 text-slate-500 dark:text-slate-400 hover:bg-slate-200/70 dark:hover:bg-slate-800'
            }`}
          >
            <Download className="w-4 h-4 shrink-0" />
            <span>Chụp Mã QR</span>
          </button>

          {/* Scan Mã QR */}
          <button
            type="button"
            onClick={() => {
              setNotice(null);
              setScannerOpen(true);
            }}
            className="btn-3d-cyan min-h-[50px] px-3 py-3 rounded-xl bg-gradient-to-b from-sky-500 to-sky-600 hover:from-sky-400 hover:to-sky-600 text-white font-semibold text-sm flex items-center justify-center gap-2 transition-all whitespace-nowrap cursor-pointer"
          >
            <Camera className="w-4 h-4 shrink-0" />
            <span>Scan Mã QR</span>
          </button>

          {/* Load Mã QR */}
          <input
            ref={qrImageInputRef}
            type="file"
            accept="image/*"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void handleLoadQRImage(file);
            }}
          />
          <button
            type="button"
            onClick={() => qrImageInputRef.current?.click()}
            className="btn-3d-neutral min-h-[50px] px-3 py-3 rounded-xl bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-900 dark:text-slate-100 font-semibold text-sm flex items-center justify-center gap-2 transition-all whitespace-nowrap cursor-pointer"
          >
            <ImageUp className="w-4 h-4 shrink-0" />
            <span>Load Mã QR</span>
          </button>
        </div>

        {/* 6. Transfer Progress & Completion Frame Below the 3 Buttons (Sender & Receiver) */}
        {(senderPanelOpen && selectedFile) || receiveState.active ? (
          <section
            aria-label="Bảng thông tin gửi và nhận tệp"
            className="space-y-4"
          >
            {/* Sender Status Table */}
            {senderPanelOpen && selectedFile && (
              <div className="card-3d rounded-2xl bg-white dark:bg-[#111827] p-5 space-y-4">
                <div className="flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <p className="text-xs font-semibold text-blue-600 dark:text-blue-400">
                      Thiết bị Gửi
                    </p>
                    <h2 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {selectedFile.name}
                    </h2>
                    <p className="mt-0.5 text-xs font-mono-tabular text-slate-500 dark:text-slate-400">
                      Dung lượng: {formatBytes(selectedFile.size)}
                    </p>
                  </div>

                  {peers.length === 0 && (
                    <button
                      type="button"
                      onClick={() => setSenderPanelOpen(false)}
                      className="btn-3d-neutral min-h-[40px] px-4 py-1.5 rounded-xl bg-white dark:bg-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 transition-all whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      OK
                    </button>
                  )}
                </div>

                {peers.length === 0 ? (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-slate-600 dark:text-slate-300">
                        Đang chờ thiết bị nhận quét hoặc tải mã QR...
                      </span>
                      <span className="font-mono-tabular font-semibold text-slate-700 dark:text-slate-200">
                        0%
                      </span>
                    </div>
                    <div className="h-2.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                      <div className="h-full bg-blue-600 w-0 transition-all duration-150" />
                    </div>
                  </div>
                ) : (
                  <div className="space-y-4 pt-2 border-t border-slate-200 dark:border-slate-800">
                    {peers.map((peer) => {
                      const pct =
                        peer.totalBytes > 0
                          ? Math.min(100, Math.round((peer.bytesTransferred / peer.totalBytes) * 100))
                          : 0;
                      const isDone = peer.status === 'completed';
                      const isErr = peer.status === 'error';

                      return (
                        <div key={peer.peerId} className="space-y-2.5">
                          <div className="flex items-center justify-between gap-3 text-xs sm:text-sm">
                            <span className="font-medium text-slate-800 dark:text-slate-200 truncate">
                              Gửi tới {peer.deviceName} · {isDone ? 'Đã Gửi Xong' : peer.message || 'Đang kết nối'}
                            </span>
                            <span className="font-mono-tabular font-bold text-slate-900 dark:text-white shrink-0">
                              {pct}%
                            </span>
                          </div>

                          <div className="h-2.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                            <div
                              className={`h-full transition-all duration-150 ${
                                isDone
                                  ? 'bg-emerald-500'
                                  : isErr
                                  ? 'bg-rose-500'
                                  : 'bg-blue-600'
                              }`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>

                          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono-tabular text-slate-500 dark:text-slate-400">
                            <span>
                              {formatBytes(peer.bytesTransferred)} / {formatBytes(peer.totalBytes)}
                            </span>
                            <span>
                              {peer.status === 'transferring' && peer.speedBps > 0
                                ? `${formatBytes(peer.speedBps)}/s · ${
                                    peer.transportMode === 'localsend-lan'
                                      ? 'LocalSend LAN'
                                      : peer.transportMode === 'croc-p2p'
                                      ? 'Croc P2P'
                                      : peer.transportMode === 'croc-turn'
                                      ? 'Croc TURN P2P'
                                      : peer.transportMode === 'croc-ws-relay'
                                      ? 'Croc Đường hầm nhanh'
                                      : 'Croc WSS mã hóa'
                                  }`
                                : isDone
                                ? 'Hoàn tất 100%'
                                : peer.transportMode === 'localsend-lan'
                                ? 'LocalSend LAN'
                                : peer.transportMode === 'croc-turn'
                                ? 'Croc TURN P2P'
                                : 'Croc P2P'}
                            </span>
                          </div>

                          {(isDone || isErr) && (
                            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                              <div
                                className={`flex items-center gap-2 text-sm font-bold ${
                                  isDone
                                    ? 'text-emerald-600 dark:text-emerald-400'
                                    : 'text-rose-600 dark:text-rose-400'
                                }`}
                              >
                                {isDone ? (
                                  <CheckCircle2 className="w-5 h-5 shrink-0" />
                                ) : (
                                  <AlertCircle className="w-5 h-5 shrink-0" />
                                )}
                                <span>{isDone ? 'Đã Gửi Xong' : peer.message || 'Lỗi gửi tệp'}</span>
                              </div>

                              <button
                                type="button"
                                onClick={() => setSenderPanelOpen(false)}
                                className="btn-3d-emerald min-h-[44px] px-6 py-2 rounded-xl bg-gradient-to-b from-emerald-500 to-emerald-600 hover:from-emerald-400 hover:to-emerald-600 text-white text-sm font-bold transition-all whitespace-nowrap shrink-0 cursor-pointer"
                              >
                                OK
                              </button>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {/* Receiver Status Table */}
            {receiveState.active && (
              <div className="card-3d rounded-2xl bg-white dark:bg-[#111827] p-5 space-y-4">
                <div className="flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <p className="text-xs font-semibold text-sky-600 dark:text-sky-400">
                      Thiết bị Nhận
                      {receiveState.senderDeviceName ? ` · Từ ${receiveState.senderDeviceName}` : ''}
                    </p>
                    <h2 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {receiveState.fileInfo?.name || 'Đang nhận thông tin tập tin...'}
                    </h2>
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      {receiveState.status === 'completed' ? 'Đã Nhận File' : receiveState.message}
                      {receiveState.status === 'transferring' && receiveState.speedBps > 0
                        ? ` · ${formatBytes(receiveState.speedBps)}/s`
                        : ''}
                    </p>
                  </div>

                  <div className="flex items-center gap-2.5 shrink-0">
                    <span className="font-mono-tabular text-base font-bold text-slate-900 dark:text-white">
                      {receiveProgressPct}%
                    </span>
                    {receiveState.status !== 'completed' && receiveState.status !== 'error' && (
                      <button
                        type="button"
                        onClick={() => {
                          receiverRef.current?.close();
                          setReceiveState((prev) => ({ ...prev, active: false }));
                        }}
                        className="btn-3d-neutral min-h-[36px] px-3 py-1 rounded-xl bg-white dark:bg-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 transition-all whitespace-nowrap cursor-pointer"
                      >
                        Hủy
                      </button>
                    )}
                  </div>
                </div>

                {receiveState.totalBytes > 0 && receiveState.status !== 'error' && (
                  <div className="space-y-1.5">
                    <div className="h-2.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                      <div
                        className={`h-full transition-all duration-150 ${
                          receiveState.status === 'completed' ? 'bg-emerald-500' : 'bg-sky-500'
                        }`}
                        style={{ width: `${receiveProgressPct}%` }}
                      />
                    </div>
                    <div className="flex items-center justify-between text-xs font-mono-tabular text-slate-500 dark:text-slate-400">
                      <span>
                        {formatBytes(receiveState.bytesTransferred)} / {formatBytes(receiveState.totalBytes)}
                      </span>
                      <span>
                        {receiveProgressPct}% ·{' '}
                        {receiveState.transportMode === 'localsend-lan'
                          ? 'LocalSend LAN (Cùng mạng gia đình)'
                          : receiveState.transportMode === 'croc-p2p'
                          ? 'Croc P2P Trực tiếp'
                          : receiveState.transportMode === 'croc-turn'
                          ? 'Croc TURN P2P (Wi-Fi/4G/5G)'
                          : receiveState.transportMode === 'croc-ws-relay'
                          ? 'Croc Đường hầm nhanh (Wi-Fi/4G/5G)'
                          : 'Croc WSS mã hóa 4G/5G'}
                      </span>
                    </div>
                  </div>
                )}

                {receiveState.status === 'completed' && receiveState.result && (
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-200 dark:border-slate-800">
                    <div className="flex items-center gap-2 text-sm text-emerald-600 dark:text-emerald-400 font-bold">
                      <CheckCircle2 className="w-5 h-5 shrink-0" />
                      <span>Đã Nhận File</span>
                    </div>

                    <div className="flex items-center gap-2.5">
                      <button
                        type="button"
                        onClick={() => {
                          if (receiveState.result) {
                            triggerFileDownload(receiveState.result.blob, receiveState.result.name);
                          }
                        }}
                        className="btn-3d-neutral min-h-[44px] px-4 py-2 rounded-xl bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-800 dark:text-slate-100 text-sm font-semibold flex items-center gap-2 transition-all whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        <Download className="w-4 h-4" />
                        <span>Tải lại tệp</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          receiverRef.current?.close();
                          setReceiveState((prev) => ({ ...prev, active: false }));
                        }}
                        className="btn-3d-emerald min-h-[44px] px-6 py-2 rounded-xl bg-gradient-to-b from-emerald-500 to-emerald-600 hover:from-emerald-400 hover:to-emerald-600 text-white text-sm font-bold transition-all whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        OK
                      </button>
                    </div>
                  </div>
                )}

                {receiveState.status === 'error' && (
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-200 dark:border-slate-800">
                    <div className="flex items-center gap-2 text-sm text-rose-600 dark:text-rose-400 font-medium">
                      <AlertCircle className="w-4 h-4 shrink-0" />
                      <span>{receiveState.error || receiveState.message}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        receiverRef.current?.close();
                        setReceiveState((prev) => ({ ...prev, active: false }));
                      }}
                      className="btn-3d-neutral min-h-[44px] px-6 py-2 rounded-xl bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-800 dark:text-slate-100 text-sm font-bold transition-all whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      OK
                    </button>
                  </div>
                )}
              </div>
            )}
          </section>
        ) : null}
      </main>

      {/* Footer */}
      <footer className="border-t border-slate-200/80 dark:border-slate-800/80 py-5 px-4 text-center">
        <div className="flex flex-wrap items-center justify-center gap-1.5 text-xs sm:text-sm text-slate-500 dark:text-slate-400">
          <span>Thiết Kế Trần Cường -</span>
          <a
            href="https://zalo.me/0907860662"
            target="_blank"
            rel="noopener noreferrer"
            title="Mở Zalo kết bạn 0907860662"
            aria-label="Mở Zalo và thêm số 0907860662"
            className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200 hover:text-blue-600 dark:hover:text-blue-400 transition-colors"
          >
            <svg
              viewBox="0 0 36 36"
              className="w-6 h-6 shrink-0 rounded-lg shadow-sm"
              aria-hidden="true"
            >
              <rect width="36" height="36" rx="9" fill="#0068FF" />
              <path
                d="M18 5.5c-6.9 0-12.5 4.8-12.5 10.8 0 3.4 1.8 6.4 4.7 8.4l-1.1 4.4 4.4-2.3c1.4.4 2.9.6 4.5.6 6.9 0 12.5-4.8 12.5-10.8S24.9 5.5 18 5.5z"
                fill="#FFFFFF"
              />
              <text
                x="18"
                y="19.5"
                textAnchor="middle"
                fill="#0068FF"
                fontFamily="system-ui, -apple-system, sans-serif"
                fontWeight="800"
                fontSize="8.5"
                letterSpacing="-0.2"
              >
                Zalo
              </text>
            </svg>
            <span>Zalo</span>
            <span className="font-mono-tabular underline underline-offset-4">0907860662</span>
          </a>
        </div>
      </footer>

      {/* Live Camera QR Scanner Modal */}
      <QrScannerModal
        isOpen={scannerOpen}
        onClose={() => setScannerOpen(false)}
        onDetected={handleQrScanned}
      />
    </div>
  );
}
