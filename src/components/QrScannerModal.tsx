import { useEffect, useRef, useState } from 'react';
import jsQR from 'jsqr';
import { Camera, RefreshCw, X } from 'lucide-react';

interface QrScannerModalProps {
  isOpen: boolean;
  onClose: () => void;
  onDetected: (rawData: string) => void;
}

export function QrScannerModal({ isOpen, onClose, onDetected }: QrScannerModalProps) {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);
  const detectedRef = useRef(false);

  const [facingMode, setFacingMode] = useState<'environment' | 'user'>('environment');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [starting, setStarting] = useState(true);

  useEffect(() => {
    if (!isOpen) return;

    detectedRef.current = false;
    setErrorMsg(null);
    setStarting(true);

    let cancelled = false;

    const stopStream = () => {
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
      if (streamRef.current) {
        streamRef.current.getTracks().forEach((track) => track.stop());
        streamRef.current = null;
      }
    };

    const startCamera = async () => {
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        setErrorMsg('Trình duyệt này không hỗ trợ mở camera trực tiếp. Vui lòng dùng nút Load Mã QR từ ảnh.');
        setStarting(false);
        return;
      }

      try {
        const stream = await navigator.mediaDevices.getUserMedia({
          video: {
            facingMode: { ideal: facingMode },
            width: { ideal: 1280 },
            height: { ideal: 720 },
          },
          audio: false,
        });

        if (cancelled) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }

        streamRef.current = stream;
        const video = videoRef.current;
        if (video) {
          video.srcObject = stream;
          await video.play();
        }
        setStarting(false);

        const scanFrame = () => {
          if (cancelled || detectedRef.current) return;
          const vid = videoRef.current;
          const canvas = canvasRef.current;
          if (vid && canvas && vid.readyState === vid.HAVE_ENOUGH_DATA && vid.videoWidth > 0) {
            const w = vid.videoWidth;
            const h = vid.videoHeight;
            if (canvas.width !== w || canvas.height !== h) {
              canvas.width = w;
              canvas.height = h;
            }
            const ctx = canvas.getContext('2d', { willReadFrequently: true });
            if (ctx) {
              ctx.drawImage(vid, 0, 0, w, h);
              const imgData = ctx.getImageData(0, 0, w, h);
              const code = jsQR(imgData.data, w, h, {
                inversionAttempts: 'dontInvert',
              });
              if (code && code.data) {
                detectedRef.current = true;
                stopStream();
                onDetected(code.data);
                return;
              }
            }
          }
          rafRef.current = requestAnimationFrame(scanFrame);
        };

        rafRef.current = requestAnimationFrame(scanFrame);
      } catch (err) {
        if (cancelled) return;
        const message =
          err instanceof Error && err.name === 'NotAllowedError'
            ? 'Quyền truy cập camera bị từ chối. Hãy cho phép camera trong trình duyệt hoặc dùng nút Load Mã QR.'
            : 'Không tìm thấy camera khả dụng trên thiết bị. Bạn có thể dùng nút Load Mã QR để chọn ảnh.';
        setErrorMsg(message);
        setStarting(false);
      }
    };

    void startCamera();

    return () => {
      cancelled = true;
      stopStream();
    };
  }, [isOpen, facingMode, onDetected]);

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Quét mã QR bằng camera"
    >
      <div className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <Camera className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Scan Mã QR LocalShare
            </h2>
          </div>
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setFacingMode((prev) => (prev === 'environment' ? 'user' : 'environment'))}
              className="min-h-[40px] min-w-[40px] flex items-center justify-center rounded-lg text-slate-600 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800 transition-colors"
              title="Đổi camera trước/sau"
              aria-label="Đổi camera"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={onClose}
              className="min-h-[40px] min-w-[40px] flex items-center justify-center rounded-lg text-slate-600 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800 transition-colors"
              aria-label="Đóng trình quét camera"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        <div className="p-5">
          <div className="relative aspect-square w-full overflow-hidden rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-center">
            <video
              ref={videoRef}
              playsInline
              muted
              autoPlay
              className="h-full w-full object-cover"
            />
            <canvas ref={canvasRef} className="hidden" />

            {!errorMsg && (
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
                <div className="h-56 w-56 rounded-2xl border-2 border-blue-400/90 shadow-[0_0_0_9999px_rgba(0,0,0,0.45)]" />
              </div>
            )}

            {starting && !errorMsg && (
              <div className="absolute inset-0 flex flex-col items-center justify-center bg-slate-950/80 text-slate-200 text-sm">
                Đang khởi động camera...
              </div>
            )}

            {errorMsg && (
              <div className="absolute inset-0 flex flex-col items-center justify-center bg-slate-950 p-6 text-center">
                <p className="text-sm text-rose-400 leading-relaxed">{errorMsg}</p>
              </div>
            )}
          </div>

          <p className="mt-4 text-center text-xs text-slate-500 dark:text-slate-400">
            Đưa mã QR của thiết bị gửi vào khung ngắm. Hệ thống sẽ tự động bắt tay LocalShare P2P và tải tệp về máy.
          </p>
        </div>
      </div>
    </div>
  );
}
