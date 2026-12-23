//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import type { IsEqual } from 'type-fest';

import { RequestOptions, AuthenticatedChatConnection } from '../Chat.js';
import * as NativeNice from '../../NativeNice.js';
import type { AssertTrue } from '../../internal.js';
import type {
  PhoneNumberMismatch,
  StandardNetworkError,
} from '../../Errors.js';
import type { SenderCertificate } from '../../ProtocolTypes.js';
import type { Aci } from '../../Address.js';
import type { PublicKey } from '../../EcKeys.js';

declare module '../Chat' {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface AuthenticatedChatConnection extends AuthCredentialsService {}
}

/**
 * The certificates the current device attaches to its sealed sender messages.
 */
export type SenderCertificates = {
  /** `null` if the account has no phone number. */
  withE164: SenderCertificate | null;
  withoutE164: SenderCertificate;
};

// The bridge already produces exactly the public shape, so no conversion is needed. This fails to
// compile if the generated NativeNice.SenderCertificatesInternal stops matching.
type _SenderCertificatesMatchesBridge = AssertTrue<
  IsEqual<SenderCertificates, NativeNice.SenderCertificatesInternal>
>;

export interface AuthCredentialsService {
  /**
   * Fetches certificates that identify the current device to the recipients of
   * its sealed sender messages.
   *
   * Both certificates are fetched together so the server does not learn which
   * one the caller will use. Each is checked against the given account, device,
   * phone number and trust roots, and will not expire within the hour.
   *
   * @param request.e164 `null` if the account has no phone number
   * @param request.now defaults to the current time if not provided
   * @throws {PhoneNumberMismatch} if the server's phone number for the account
   * does not match `e164`
   * @throws {StandardNetworkError}
   */
  getSenderCertificates: (
    request: {
      aci: Aci;
      deviceId: number;
      e164: string | null;
      trustRoots: ReadonlyArray<PublicKey>;
      now?: Date;
    },
    options?: RequestOptions
  ) => Promise<SenderCertificates>;
}

AuthenticatedChatConnection.prototype.getSenderCertificates = async function (
  { aci, deviceId, e164, trustRoots, now },
  options?
): Promise<SenderCertificates> {
  return await NativeNice.AuthenticatedChatConnection_get_sender_certificates({
    asyncContext: this.asyncContext,
    abortSignal: options?.abortSignal,
    chat: this.chatService,
    aci,
    deviceId,
    e164,
    trustRoots: [...trustRoots],
    now: (now ?? new Date()).getTime(),
  });
};
