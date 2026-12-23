//
// Copyright 2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.zkgroup.calllinks;

import static org.signal.libsignal.internal.FilterExceptions.filterExceptions;
import static org.signal.libsignal.zkgroup.internal.Constants.RANDOM_LENGTH;

import java.security.SecureRandom;
import java.time.Instant;
import org.signal.libsignal.internal.Native;
import org.signal.libsignal.protocol.ServiceId.Aci;
import org.signal.libsignal.zkgroup.GenericServerPublicParams;
import org.signal.libsignal.zkgroup.InvalidInputException;
import org.signal.libsignal.zkgroup.VerificationFailedException;
import org.signal.libsignal.zkgroup.internal.ByteArray;

public final class CreateCallLinkCredentialRequestContext extends ByteArray {

  public CreateCallLinkCredentialRequestContext(byte[] contents) throws InvalidInputException {
    super(contents);
    filterExceptions(
        InvalidInputException.class,
        () -> Native.CreateCallLinkCredentialRequestContext_CheckValidContents(contents));
  }

  public static CreateCallLinkCredentialRequestContext forRoom(byte[] roomId) {
    return forRoom(roomId, new SecureRandom());
  }

  public static CreateCallLinkCredentialRequestContext forRoom(
      byte[] roomId, SecureRandom secureRandom) {
    byte[] random = new byte[RANDOM_LENGTH];
    secureRandom.nextBytes(random);

    byte[] newContents =
        Native.CreateCallLinkCredentialRequestContext_NewDeterministic(roomId, random);

    try {
      return new CreateCallLinkCredentialRequestContext(newContents);
    } catch (InvalidInputException e) {
      throw new AssertionError(e);
    }
  }

  public CreateCallLinkCredentialRequest getRequest() {
    byte[] newContents = Native.CreateCallLinkCredentialRequestContext_GetRequest(contents);

    try {
      return new CreateCallLinkCredentialRequest(newContents);
    } catch (InvalidInputException e) {
      throw new AssertionError(e);
    }
  }

  /**
   * Produces the CreateCallLinkCredential from a server-generated response.
   *
   * <p>Equivalent to {@link #receiveResponse(CreateCallLinkCredentialResponse, Aci, Instant,
   * GenericServerPublicParams)} with the current time.
   */
  public CreateCallLinkCredential receiveResponse(
      CreateCallLinkCredentialResponse response, Aci userId, GenericServerPublicParams params)
      throws VerificationFailedException {
    return receiveResponse(response, userId, Instant.now(), params);
  }

  /**
   * Produces the CreateCallLinkCredential from a server-generated response.
   *
   * @param now The current time, used to check that the server-chosen timestamp in the response is
   *     within a day of today.
   * @throws VerificationFailedException if the credential is invalid or its timestamp is out of
   *     range
   */
  public CreateCallLinkCredential receiveResponse(
      CreateCallLinkCredentialResponse response,
      Aci userId,
      Instant now,
      GenericServerPublicParams params)
      throws VerificationFailedException {
    byte[] newContents =
        filterExceptions(
            VerificationFailedException.class,
            () ->
                Native.CreateCallLinkCredentialRequestContext_ReceiveResponse(
                    getInternalContentsForJNI(),
                    response.getInternalContentsForJNI(),
                    userId.toServiceIdFixedWidthBinary(),
                    now.getEpochSecond(),
                    params.getInternalContentsForJNI()));

    try {
      return new CreateCallLinkCredential(newContents);
    } catch (InvalidInputException e) {
      throw new AssertionError(e);
    }
  }
}
