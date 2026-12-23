//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

import { config, expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';

import * as Native from '../../Native.js';
import * as util from '../util.js';
import { TokioAsyncContext, UnauthProvisioningService } from '../../net.js';
import { connectUnauth } from './ServiceTestUtils.js';
import { ErrorCode, LibSignalErrorBase } from '../../Errors.js';

use(chaiAsPromised);

util.initLogger();
config.truncateThreshold = 0;

describe('UnauthProvisioningService', () => {
  it('rejects provisionMessage before qrCodeContents', async () => {
    const tokio = new TokioAsyncContext(Native.TokioAsyncContext_new());
    const [chat] = connectUnauth<UnauthProvisioningService>(tokio);
    const session = chat.openProvisioningSession({ provisioningType: 'link' });
    await expect(session.provisionMessage())
      .to.eventually.be.rejectedWith(LibSignalErrorBase)
      .and.deep.include({ code: ErrorCode.Generic });
    session.close();
  });

  it('rejects pending and later calls once closed', async () => {
    const tokio = new TokioAsyncContext(Native.TokioAsyncContext_new());
    const [chat] = connectUnauth<UnauthProvisioningService>(tokio);
    const session = chat.openProvisioningSession({ provisioningType: 'link' });
    // The fake server never sends an address, so this waits until the session is closed.
    const qrCodeContents = session.qrCodeContents();
    session.close();
    await expect(qrCodeContents)
      .to.eventually.be.rejectedWith(LibSignalErrorBase)
      .and.deep.include({ code: ErrorCode.IoError });

    await expect(session.provisionMessage())
      .to.eventually.be.rejectedWith(LibSignalErrorBase)
      .and.deep.include({ code: ErrorCode.IoError });
  });
});
