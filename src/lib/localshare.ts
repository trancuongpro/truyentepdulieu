/**
 * Compatibility wrapper exporting the Croc v10 transfer engine
 * under the existing UI module interface so zero UI/QR changes are needed.
 */

export {
  CrocSender as LocalShareSender,
  CrocReceiver as LocalShareReceiver,
  CROC_RTC_CONFIG,
  type CrocSenderCallbacks,
  type CrocReceiverCallbacks,
  type CrocReceiverStatus,
} from './croc';

export {
  generateCrocCredentials as generateSessionCredentials,
  buildCrocShareUrl as buildLocalShareUrl,
  parseCrocQR as parseLocalShareQR,
  detectDeviceLabel,
  formatBytes,
  triggerFileDownload,
  type FileMetadata,
  type CrocQRPayload as LocalShareQRPayload,
  type PeerTransferStatus,
  type TransportMode,
  type PeerProgressState,
  type ReceivedFileResult,
} from './crocProtocol';
