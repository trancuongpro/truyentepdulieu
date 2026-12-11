import QRCode from 'qrcode';
import jsQR from 'jsqr';
import { formatBytes } from './localshare';

export async function renderQRCodeToCanvas(
  canvas: HTMLCanvasElement,
  text: string
): Promise<void> {
  await QRCode.toCanvas(canvas, text, {
    width: 280,
    margin: 2,
    errorCorrectionLevel: 'M',
    color: {
      dark: '#090D16',
      light: '#FFFFFF',
    },
  });
}

/**
 * Generates a clean, high-resolution snapshot PNG of the QR code card
 * with file name, size, and LocalShare session ID, and triggers download.
 */
export function captureAndSaveQRCard(
  qrCanvas: HTMLCanvasElement,
  fileName: string,
  fileSize: number,
  sessionId: string
): void {
  const width = 640;
  const height = 780;
  const out = document.createElement('canvas');
  out.width = width;
  out.height = height;
  const ctx = out.getContext('2d');
  if (!ctx) return;

  // Clean crisp card background
  ctx.fillStyle = '#FFFFFF';
  ctx.fillRect(0, 0, width, height);

  // Subtle outer frame
  ctx.strokeStyle = '#E2E8F0';
  ctx.lineWidth = 2;
  ctx.strokeRect(20, 20, width - 40, height - 40);

  // Header
  ctx.fillStyle = '#0F172A';
  ctx.font = '700 28px "Plus Jakarta Sans", system-ui, sans-serif';
  ctx.textAlign = 'center';
  ctx.fillText('Truyền Tệp — LocalShare P2P', width / 2, 82);

  ctx.fillStyle = '#475569';
  ctx.font = '500 18px "JetBrains Mono", monospace';
  ctx.fillText(`Phiên: ${sessionId}`, width / 2, 118);

  // QR Image centered
  const qrSize = 420;
  const qrX = (width - qrSize) / 2;
  const qrY = 152;
  ctx.drawImage(qrCanvas, qrX, qrY, qrSize, qrSize);

  // File info below QR
  ctx.fillStyle = '#0F172A';
  ctx.font = '600 20px "Plus Jakarta Sans", system-ui, sans-serif';
  const truncatedName =
    fileName.length > 34 ? `${fileName.slice(0, 18)}...${fileName.slice(-12)}` : fileName;
  ctx.fillText(truncatedName, width / 2, 628);

  ctx.fillStyle = '#64748B';
  ctx.font = '500 17px "JetBrains Mono", monospace';
  ctx.fillText(formatBytes(fileSize), width / 2, 662);

  ctx.fillStyle = '#94A3B8';
  ctx.font = '400 15px "Plus Jakarta Sans", system-ui, sans-serif';
  ctx.fillText('Quét hoặc tải ảnh QR trong ứng dụng Truyền Tệp để nhận tệp', width / 2, 718);

  out.toBlob((blob) => {
    if (!blob) return;
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `Ma-QR-${sessionId}.png`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  }, 'image/png');
}

/**
 * Decodes a QR code from an uploaded image File (PNG/JPG/WebP) using an offscreen canvas + jsQR.
 * Scales large smartphone screenshots down cleanly and tries both original and inverted contrast.
 */
export async function decodeQRFromImageFile(file: File): Promise<string | null> {
  const imageUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const image = new Image();
      image.onload = () => resolve(image);
      image.onerror = () => reject(new Error('Không thể đọc tệp ảnh.'));
      image.src = imageUrl;
    });

    const maxDim = 1200;
    const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
    const width = Math.max(1, Math.round(img.width * scale));
    const height = Math.max(1, Math.round(img.height * scale));

    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) return null;

    ctx.drawImage(img, 0, 0, width, height);
    const imageData = ctx.getImageData(0, 0, width, height);
    const result = jsQR(imageData.data, width, height, {
      inversionAttempts: 'attemptBoth',
    });

    return result ? result.data : null;
  } finally {
    URL.revokeObjectURL(imageUrl);
  }
}
