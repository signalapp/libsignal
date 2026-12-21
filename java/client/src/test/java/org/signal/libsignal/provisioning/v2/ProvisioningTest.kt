//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.provisioning.v2

import org.junit.Test
import org.signal.libsignal.net.ProvisioningPublicKeyMismatchException
import org.signal.libsignal.protocol.InvalidMessageException
import org.signal.libsignal.provisioning.ProvisioningType
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class ProvisioningTest {
  /** Encrypts [message] the way a primary would, after checking the secondary's public key against its hash. */
  private fun encrypt(
    secondary: RecvProvisionCiphertextState,
    message: ByteArray,
    provisioningType: ProvisioningType = ProvisioningType.LINK,
    linkingSecretsBlob: ByteArray? = null,
  ): EncryptedProvisionMessage =
    Provisioning.encryptProvisionMessage(
      ProvisioningPublicKey(secondary.publicKey, secondary.publicKeyHash),
      secondary.psk,
      message,
      provisioningType,
      linkingSecretsBlob,
    )

  @Test
  fun testRoundTrip() {
    for (provisioningType in ProvisioningType.entries) {
      val secondary = RecvProvisionCiphertextState.generate(provisioningType)
      assertEquals(1665, secondary.publicKey.size)
      assertEquals(32, secondary.publicKeyHash.size)
      assertEquals(32, secondary.psk.size)

      val message = "provision message".toByteArray()
      val existingBlob = ByteArray(64) { 0x11 }
      val encrypted = encrypt(secondary, message, provisioningType, existingBlob)
      val decrypted = secondary.decryptEnvelope(encrypted.envelope.serialize())
      assertContentEquals(message, decrypted.provisionMessage)

      // The primary appends the same 64-byte entry the secondary gets.
      assertEquals(64, decrypted.linkingSecretsBlob.size)
      assertContentEquals(existingBlob + decrypted.linkingSecretsBlob, encrypted.linkingSecretsBlob)
    }
  }

  @Test
  fun testDecryptOnlyOnce() {
    val secondary = RecvProvisionCiphertextState.generate(ProvisioningType.LINK)
    val publicKey = secondary.publicKey
    val envelope = encrypt(secondary, byteArrayOf(1, 2, 3)).envelope.serialize()
    secondary.decryptEnvelope(envelope)

    // The public parts remain, but the secrets are gone.
    assertContentEquals(publicKey, secondary.publicKey)
    assertFailsWith<IllegalArgumentException> { secondary.psk }
    assertFailsWith<IllegalArgumentException> { secondary.decryptEnvelope(envelope) }
  }

  @Test
  fun testFailedDecryptionErasesState() {
    val secondary = RecvProvisionCiphertextState.generate(ProvisioningType.LINK)
    val envelope = encrypt(secondary, byteArrayOf(1, 2, 3)).envelope.serialize()
    assertFailsWith<InvalidMessageException> { secondary.decryptEnvelope(byteArrayOf(0xff.toByte())) }
    assertFailsWith<IllegalArgumentException> { secondary.decryptEnvelope(envelope) }
  }

  @Test
  fun testWrongRecipientOrType() {
    // Every failed attempt uses up a state, so each case gets its own.
    val other = RecvProvisionCiphertextState.generate(ProvisioningType.LINK)
    val wrongRecipient = RecvProvisionCiphertextState.generate(ProvisioningType.LINK)
    val toOther = encrypt(other, byteArrayOf(1, 2, 3)).envelope.serialize()

    val wrongType = RecvProvisionCiphertextState.generate(ProvisioningType.LINK)
    val asRereg = encrypt(wrongType, byteArrayOf(1, 2, 3), ProvisioningType.REREG).envelope.serialize()

    for ((state, envelope) in listOf(wrongRecipient to toOther, wrongType to asRereg)) {
      assertFailsWith<InvalidMessageException> { state.decryptEnvelope(envelope) }
    }
  }

  @Test
  fun testPublicKeyChecks() {
    val secondary = RecvProvisionCiphertextState.generate(ProvisioningType.LINK)
    val other = RecvProvisionCiphertextState.generate(ProvisioningType.LINK)

    assertFailsWith<ProvisioningPublicKeyMismatchException> {
      ProvisioningPublicKey(secondary.publicKey, other.publicKeyHash)
    }
    assertFailsWith<InvalidMessageException> {
      ProvisioningPublicKey(secondary.publicKey.copyOf(1664), secondary.publicKeyHash)
    }
    assertFailsWith<IllegalArgumentException> {
      ProvisioningPublicKey(secondary.publicKey, secondary.publicKeyHash.copyOf(31))
    }
  }
}
