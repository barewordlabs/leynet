/**
 * `@barewordlabs/leynet-wasm` — Zero-dependency WebAssembly + TypeScript/ESM SDK for LeyNet.
 */

export {
  LeyNetWasm,
  LeyNetWasmError,
  WasmSha256,
  bytesToHex,
  hexToBytes,
  loadLeyNetWasm,
  sha256Bytes,
  sha256Hex,
  toU64Ms,
} from "./wasm.js";
export type { LeyNetWasmExports, LoadWasmOptions, WasmSource } from "./wasm.js";

export {
  LeyNetMesh,
  PairingJoiner,
  PairingOfferer,
  deriveAppDomain,
  deriveProfileIdentity,
  formatPairCode,
  generateIdentity,
  identityFromSecret,
  parsePairCode,
  validateContactCard,
} from "./protocol.js";
export type {
  AccessMode,
  ChannelProfileOptions,
  ContactInput,
  DataRegistration,
  GeneratedIdentity,
  InboundChannelMessage,
  JoinerOptions,
  MeshEvent,
  MeshOptions,
  MeshStatus,
  NamedChannelKind,
  OffererOptions,
  OpenChannelOptions,
  OpenChannelSummary,
  OpenNamedChannelOptions,
  OutboundDatagram,
  PairingResult,
  PairingStep,
  ParsedPairCode,
  PeerStatus,
  PublicIdentity,
  ResetStreamInfo,
  SelectorParity,
  SendMessageSummary,
  StepSummary,
} from "./protocol.js";

export {
  LeyNetWebClient,
  WebRTCDataChannelCarrier,
} from "./client.js";
export type {
  ActivePairingOffer,
  DatagramCarrier,
  JoinManagedNetworkOptions,
  JoinPairingOptions,
  LeyNetWebClientOptions,
  OfferPairingOptions,
  RtcDataChannelLike,
  WebSocketFactory,
  WebSocketLike,
} from "./client.js";

export { endpointToWebSocketUrl } from "./meeting.js";
export type { MeetingRefusal } from "./meeting.js";

export { NamedChannel, Peer, ServiceClient, ServiceServer } from "./named.js";
export type { NamedChannelOptions } from "./named.js";

export {
  DatagramChannel,
  LND1_HEADER_LEN,
  LND1_MAX_PAYLOAD,
  RpcClient,
  RpcIncomingCall,
  RpcOpcode,
  RpcResponseStream,
  RpcServer,
  WebRTCSignaling,
  decodeDatagram,
  decodeRpcFrame,
  encodeDatagram,
  encodeRpcFrame,
  receiveBlob,
  receiveFile,
  sendBlob,
  sendFile,
} from "./services.js";
export type {
  BlobReceiveOptions,
  BlobSendOptions,
  BlobTransferProgress,
  BlobTransferReceipt,
  DatagramChannelOptions,
  DatagramMode,
  DecodedDatagram,
  DecodedRpcFrame,
  FileReceiveOptions,
  FileReceivePrefix,
  FileSendOptions,
  FileSendSource,
  FileStreamSource,
  FileTransferProgress,
  FileTransferReceipt,
  ReceivedBlob,
  ReceivedFile,
  RpcRequestHandler,
  RtcIceCandidateLike,
  RtcPeerConnectionLike,
  RtcSessionDescriptionLike,
  WebRTCSignalingOptions,
} from "./services.js";
