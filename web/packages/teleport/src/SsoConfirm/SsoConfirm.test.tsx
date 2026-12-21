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

import { MemoryRouter } from 'react-router';

import { act, render, screen } from 'design/utils/testing';

import { SsoConfirm } from './SsoConfirm';

const CHANNEL_ID = 'test-channel-id';
const MFA_TOKEN = 'test-mfa-token';

class MockBroadcastChannel {
  static instances: MockBroadcastChannel[] = [];

  messages: unknown[] = [];
  closed = false;

  constructor(public name: string) {
    MockBroadcastChannel.instances.push(this);
  }

  postMessage(message: unknown) {
    this.messages.push(message);
  }

  close() {
    this.closed = true;
  }

  addEventListener() {}

  removeEventListener() {}
}

const OriginalBroadcastChannel = globalThis.BroadcastChannel;
const OriginalWindowClose = window.close;

beforeEach(() => {
  MockBroadcastChannel.instances = [];
  globalThis.BroadcastChannel =
    MockBroadcastChannel as unknown as typeof BroadcastChannel;
  window.close = jest.fn();
});

afterEach(() => {
  jest.restoreAllMocks();
});

afterAll(() => {
  globalThis.BroadcastChannel = OriginalBroadcastChannel;
  window.close = OriginalWindowClose;
});

function renderAt(search: string) {
  return render(
    <MemoryRouter initialEntries={[`/web/sso_confirm${search}`]}>
      <SsoConfirm />
    </MemoryRouter>
  );
}

function validSearch() {
  const response = JSON.stringify({
    username: 'test-user',
    mfa_token: MFA_TOKEN,
  });
  return `?response=${encodeURIComponent(response)}&channel_id=${CHANNEL_ID}`;
}

test('posts the mfa token on the broadcast channel and shows success', () => {
  renderAt(validSearch());

  // the token is delivered to the channel named by channel_id
  expect(MockBroadcastChannel.instances).toHaveLength(1);
  const channel = MockBroadcastChannel.instances[0];
  expect(channel.name).toBe(CHANNEL_ID);
  expect(channel.messages).toEqual([{ mfaToken: MFA_TOKEN }]);
  // success UI
  expect(screen.getByText('Verification Complete')).toBeInTheDocument();
  expect(
    screen.getByText(/return to the teleport tab to continue/i)
  ).toBeInTheDocument();
});

test('auto-closes the window after a delay, with fallback text if blocked', () => {
  jest.useFakeTimers();
  try {
    renderAt(validSearch());

    // not closed yet
    expect(window.close).not.toHaveBeenCalled();

    act(() => {
      jest.advanceTimersByTime(2000);
    });

    expect(window.close).toHaveBeenCalled();
    // window.close was mocked and window.closed stays false, so the fallback
    // message telling the user to close the window is shown.
    expect(
      screen.getByText(/if this window did not close on its own/i)
    ).toBeInTheDocument();
  } finally {
    jest.useRealTimers();
  }
});

test('unmounting closes the broadcast channel', () => {
  const { unmount } = renderAt(validSearch());
  const channel = MockBroadcastChannel.instances[0];
  expect(channel.closed).toBe(false);

  unmount();
  expect(channel.closed).toBe(true);
});

describe('invalid parameters', () => {
  test('missing response and channel_id', () => {
    renderAt('');
    expect(screen.getByText('Verification Failed')).toBeInTheDocument();
    expect(
      screen.getByText(/verification response is incomplete/i)
    ).toBeInTheDocument();
    expect(MockBroadcastChannel.instances).toHaveLength(0);
  });

  test('missing channel_id', () => {
    const response = JSON.stringify({ mfa_token: MFA_TOKEN });
    renderAt(`?response=${encodeURIComponent(response)}`);
    expect(screen.getByText('Verification Failed')).toBeInTheDocument();
    expect(MockBroadcastChannel.instances).toHaveLength(0);
  });

  test('malformed json response', () => {
    renderAt(
      `?response=${encodeURIComponent('{not json')}&channel_id=${CHANNEL_ID}`
    );
    expect(screen.getByText('Verification Failed')).toBeInTheDocument();
    expect(
      screen.getByText(/could not be parsed/i)
    ).toBeInTheDocument();
    expect(MockBroadcastChannel.instances).toHaveLength(0);
  });

  test('response without an mfa token', () => {
    const response = JSON.stringify({ username: 'test-user' });
    renderAt(`?response=${encodeURIComponent(response)}&channel_id=${CHANNEL_ID}`);
    expect(screen.getByText('Verification Failed')).toBeInTheDocument();
    expect(
      screen.getByText(/did not contain an mfa token/i)
    ).toBeInTheDocument();
    expect(MockBroadcastChannel.instances).toHaveLength(0);
  });
});
