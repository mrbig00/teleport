/**
 * Teleport
 * Copyright (C) 2026  Gravitational, Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

import { useEffect, useMemo, useState } from 'react';

import { Alert, Card, H1, P1 } from 'design';
import CardSuccess from 'design/CardSuccess';
import { Warning } from 'design/Icon';

import { LogoHero } from 'teleport/components/LogoHero';
import { useLocation } from 'teleport/components/Router';

// The delay before attempting to auto-close the popup window, so that the
// success state is visible if window.close() is blocked by the browser.
const AUTO_CLOSE_DELAY_MS = 2000;

// SsoConfirm is the landing page for a per-session SSO MFA ceremony in the
// browser (popup window). After the IdP login completes, the proxy redirects
// here with the SSO MFA response, and this page hands the MFA token back to
// the main Teleport tab over a BroadcastChannel. See the waiter side in
// services/auth (auth.waitForSsoChallengeResponse).
export function SsoConfirm() {
  const { search } = useLocation();
  // Parsed once from the URL; memoized so the delivery effect below runs a
  // single time and does not re-post the token on later state updates.
  const parsed = useMemo(() => parseParams(search), [search]);

  // Set when the token could not be delivered to the Teleport tab.
  const [postError, setPostError] = useState<string>();
  // Set when the browser blocked the auto-close of this popup.
  const [closeBlocked, setCloseBlocked] = useState(false);

  // Deliver the MFA token to the tab that started the ceremony.
  useEffect(() => {
    if (parsed.status !== 'success') {
      return;
    }

    let channel: BroadcastChannel;
    try {
      channel = new BroadcastChannel(parsed.channelId);
      channel.postMessage({ mfaToken: parsed.mfaToken });
    } catch (e) {
      setPostError(
        'Could not deliver the verification response to the Teleport tab: ' +
          e.toString()
      );
      return;
    }

    return () => {
      channel.close();
    };
  }, [parsed]);

  // Auto-close the popup once the response has been delivered. If the browser
  // refuses to close the window, show a fallback message asking the user to
  // close it manually.
  useEffect(() => {
    if (parsed.status !== 'success' || postError) {
      return;
    }

    const timeoutId = setTimeout(() => {
      window.close();
      if (!window.closed) {
        setCloseBlocked(true);
      }
    }, AUTO_CLOSE_DELAY_MS);

    return () => clearTimeout(timeoutId);
  }, [parsed, postError]);

  const errorMessage =
    postError || (parsed.status === 'error' ? parsed.message : '');
  if (parsed.status === 'error' || postError) {
    return (
      <>
        <LogoHero />
        <Card width="540px" p={7} my={4} mx="auto" textAlign="center">
          <Warning mb={3} size={64} color="error.main" />
          <H1 mb={4}>Verification Failed</H1>
          <Alert mb={3}>{errorMessage}</Alert>
          <P1 textAlign="center">
            Return to the Teleport tab and try again.
          </P1>
        </Card>
      </>
    );
  }

  return (
    <>
      <LogoHero />
      <CardSuccess title="Verification Complete">
        You have successfully verified with your identity provider. <br />
        Return to the Teleport tab to continue.
        {closeBlocked && (
          <>
            <br />
            If this window did not close on its own, you can close it now.
          </>
        )}
      </CardSuccess>
    </>
  );
}

// CliLoginResponse mirrors the JSON the proxy marshals into the "response"
// query parameter (authclient.CLILoginResponse in lib/auth/authclient). Only
// the MFA token is needed here.
type CliLoginResponse = {
  mfa_token?: unknown;
};

type ParsedParams =
  | { status: 'success'; mfaToken: string; channelId: string }
  | { status: 'error'; message: string };

function parseParams(search: string): ParsedParams {
  const params = new URLSearchParams(search);
  const channelId = params.get('channel_id');
  const response = params.get('response');
  if (!channelId || !response) {
    return {
      status: 'error',
      message:
        'The verification response is incomplete. Please start the request again from the Teleport tab.',
    };
  }

  let parsed: CliLoginResponse;
  try {
    parsed = JSON.parse(response);
  } catch {
    return {
      status: 'error',
      message: 'The verification response could not be parsed.',
    };
  }

  const mfaToken = parsed?.mfa_token;
  if (typeof mfaToken !== 'string' || !mfaToken) {
    return {
      status: 'error',
      message: 'The verification response did not contain an MFA token.',
    };
  }

  return { status: 'success', mfaToken, channelId };
}
