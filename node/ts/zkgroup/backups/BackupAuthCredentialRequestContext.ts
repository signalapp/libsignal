//
// Copyright 2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import type { Bytes } from '@signalapp/types';

import ByteArray from '../internal/ByteArray.js';
import * as Native from '../../Native.js';

import BackupAuthCredentialRequest from './BackupAuthCredentialRequest.js';
import BackupAuthCredentialResponse from './BackupAuthCredentialResponse.js';
import BackupAuthCredential from './BackupAuthCredential.js';
import BackupCredentialType from './BackupCredentialType.js';
import GenericServerPublicParams from '../GenericServerPublicParams.js';
import * as uuid from '../../uuid.js';

type Uuid = uuid.Uuid;

export default class BackupAuthCredentialRequestContext extends ByteArray {
  private readonly __type?: never;

  constructor(contents: Bytes) {
    super(
      contents,
      Native.BackupAuthCredentialRequestContext_CheckValidContents
    );
  }

  static create(
    backupKey: Bytes,
    aci: Uuid
  ): BackupAuthCredentialRequestContext {
    return new BackupAuthCredentialRequestContext(
      Native.BackupAuthCredentialRequestContext_New(backupKey, uuid.parse(aci))
    );
  }

  getRequest(): BackupAuthCredentialRequest {
    return new BackupAuthCredentialRequest(
      Native.BackupAuthCredentialRequestContext_GetRequest(this.contents)
    );
  }

  /**
   * Validates and unblinds a credential issued by the chat server.
   *
   * @param redemptionTime the redemption time the credential was requested for
   * @param type the type of credential this context's backup ID was registered for
   * @throws if the response is invalid, or was not issued for `redemptionTime` and `type`
   */
  receive(
    response: BackupAuthCredentialResponse,
    redemptionTime: number,
    type: BackupCredentialType,
    params: GenericServerPublicParams
  ): BackupAuthCredential {
    return new BackupAuthCredential(
      Native.BackupAuthCredentialRequestContext_ReceiveResponse(
        this.contents,
        response.contents,
        redemptionTime,
        type,
        params.contents
      )
    );
  }
}
