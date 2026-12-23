/**
 * `@barewordlabs/leynet-wasm` — Zero-dependency WebAssembly + TypeScript/ESM SDK for LeyNet.
 */

export {
  LeyNetWasm,
  LeyNetWasmError,
  bytesToHex,
  hexToBytes,
  loadLeyNetWasm,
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
  OffererOptions,
  OpenChannelOptions,
  OpenChannelSummary,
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
  endpointToWebSocketUrl,
} from "./client.js";
export type {
  ActivePairingOffer,
  DatagramCarrier,
  JoinPairingOptions,
  LeyNetWebClientOptions,
  OfferPairingOptions,
  RtcDataChannelLike,
  WebSocketFactory,
  WebSocketLike,
} from "./client.js";

export {
  RpcClient,
  RpcIncomingCall,
  RpcOpcode,
  RpcResponseStream,
  RpcServer,
  decodeRpcFrame,
  encodeRpcFrame,
  receiveBlob,
  sendBlob,
} from "./services.js";
export type {
  BlobReceiveOptions,
  BlobSendOptions,
  BlobTransferProgress,
  BlobTransferReceipt,
  DecodedRpcFrame,
  ReceivedBlob,
  RpcRequestHandler,
} from "./services.js";
