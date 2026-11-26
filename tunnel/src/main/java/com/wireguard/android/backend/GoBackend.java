/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import android.util.Log;

import com.proton.gopenpgp.wgAndroid.WgAndroid;
import com.wireguard.android.backend.BackendException.Reason;
import com.wireguard.android.backend.Tunnel.State;
import com.wireguard.config.Config;
import com.wireguard.config.InetEndpoint;
import com.wireguard.config.InetNetwork;
import com.wireguard.config.Peer;
import com.wireguard.crypto.Key;
import com.wireguard.crypto.KeyFormatException;
import com.wireguard.util.NonNullForAll;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Set;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.collection.ArraySet;

/**
 * Implementation of {@link Backend} that uses the wireguard-go userspace implementation to provide
 * WireGuard tunnels.
 */
@NonNullForAll
public final class GoBackend implements Backend {
    private static final int DNS_RESOLUTION_RETRIES = 10;
    private static final String TAG = "WireGuard/GoBackend";
    @Nullable private Config currentConfig;
    @Nullable private Tunnel currentTunnel;

    /**
     * Public constructor for GoBackend. The JNI library is replaced with the gomobile interface in
     * the wgAndroid class, so there is nothing to load.
     */
    public GoBackend() {
    }

    // The JNI interface is replaced with gomobile interface in wgAndroid class.
//    @Nullable private static native String wgGetConfig(int handle);
//
//    private static native int wgGetSocketV4(int handle);
//
//    private static native int wgGetSocketV6(int handle);
//
//    private static native void wgTurnOff(int handle);
//
//    private static native int wgSetNetworkAvailable(int handle, boolean active);
//    private static native int wgGetState(int handle);
//
//    private static native int wgTurnOn(String ifName, int tunFd, String settings, String socketType, String allowedSrcAddresses);
//
//    private static native String wgVersion();

    /**
     * Method to get the names of running tunnels.
     *
     * @return A set of string values denoting names of running tunnels.
     */
    @Override
    public Set<String> getRunningTunnelNames() {
        if (currentTunnel != null) {
            final Set<String> runningTunnels = new ArraySet<>();
            runningTunnels.add(currentTunnel.getName());
            return runningTunnels;
        }
        return Collections.emptySet();
    }

    /**
     * Get the associated {@link State} for a given {@link Tunnel}.
     *
     * @param tunnel The tunnel to examine the state of.
     * @return {@link State} associated with the given tunnel.
     */
    @Override
    public State getState(final Tunnel tunnel) {
        return currentTunnel == tunnel ? State.UP : State.DOWN;
    }

    /**
     * Get the associated {@link Statistics} for a given {@link Tunnel}.
     *
     * @param tunnel The tunnel to retrieve statistics for.
     * @return {@link Statistics} associated with the given tunnel.
     */
    @Override
    public Statistics getStatistics(final Tunnel tunnel) {
        final Statistics stats = new Statistics();
        if (tunnel != currentTunnel)
            return stats;
        final String config = WgAndroid.getConfig();
        if (config.equals(""))
            return stats;
        Key key = null;
        long rx = 0;
        long tx = 0;
        long latestHandshakeMSec = 0;
        for (final String line : config.split("\\n")) {
            if (line.startsWith("public_key=")) {
                if (key != null)
                    stats.add(key, rx, tx, latestHandshakeMSec);
                rx = 0;
                tx = 0;
                latestHandshakeMSec = 0;
                try {
                    key = Key.fromHex(line.substring(11));
                } catch (final KeyFormatException ignored) {
                    key = null;
                }
            } else if (line.startsWith("rx_bytes=")) {
                if (key == null)
                    continue;
                try {
                    rx = Long.parseLong(line.substring(9));
                } catch (final NumberFormatException ignored) {
                    rx = 0;
                }
            } else if (line.startsWith("tx_bytes=")) {
                if (key == null)
                    continue;
                try {
                    tx = Long.parseLong(line.substring(9));
                } catch (final NumberFormatException ignored) {
                    tx = 0;
                }
            } else if (line.startsWith("last_handshake_time_sec=")) {
                if (key == null)
                    continue;
                try {
                    latestHandshakeMSec += Long.parseLong(line.substring(24)) * 1000;
                } catch (final NumberFormatException ignored) {
                    latestHandshakeMSec = 0;
                }
            } else if (line.startsWith("last_handshake_time_nsec=")) {
                if (key == null)
                    continue;
                try {
                    latestHandshakeMSec += Long.parseLong(line.substring(25)) / 1000000;
                } catch (final NumberFormatException ignored) {
                    latestHandshakeMSec = 0;
                }
            }
        }
        if (key != null)
            stats.add(key, rx, tx, latestHandshakeMSec);
        return stats;
    }

    public void setNetworkAvailable(final boolean available) {
        WgAndroid.setNetworkAvailable(available);
    }

    public int getState() {
        return (int) WgAndroid.getState();
    }

    /**
     * Get the version of the underlying wireguard-go library.
     *
     * @return {@link String} value of the version of the wireguard-go library.
     */
    @Override
    public String getVersion() {
        return WgAndroid.getVersion();
    }

    /**
     * Change the state of a given {@link Tunnel}, optionally applying a given {@link Config}.
     *
     * @param tunnel The tunnel to control the state of.
     * @param state  The new state for this tunnel. Must be {@code UP}, {@code DOWN}, or
     *               {@code TOGGLE}.
     * @param config The configuration for this tunnel, may be null if state is {@code DOWN}.
     * @return {@link State} of the tunnel after state changes are applied.
     * @throws Exception Exception raised while changing tunnel state.
     */
    @Override
    public State setState(final Tunnel tunnel, State state, @Nullable final Config config) throws Exception {
        return setState(tunnel, state, config, "udp", 0);
    }

    public State setState(final Tunnel tunnel, State state, @Nullable final Config config,
                          @NonNull final String socketType, final int serverNameStrategy) throws Exception {
        final State originalState = getState(tunnel);

        if (state == State.TOGGLE)
            state = originalState == State.UP ? State.DOWN : State.UP;
        if (state == originalState && tunnel == currentTunnel && config == currentConfig)
            return originalState;
        if (state == State.UP) {
            final Config originalConfig = currentConfig;
            final Tunnel originalTunnel = currentTunnel;
            if (currentTunnel != null)
                setStateInternal(currentTunnel, null, State.DOWN, socketType, serverNameStrategy);
            try {
                setStateInternal(tunnel, config, state, socketType, serverNameStrategy);
            } catch (final Exception e) {
                if (originalTunnel != null)
                    setStateInternal(originalTunnel, originalConfig, State.UP, socketType, serverNameStrategy);
                throw e;
            }
        } else if (state == State.DOWN && tunnel == currentTunnel) {
            setStateInternal(tunnel, null, State.DOWN, socketType, serverNameStrategy);
        }
        return getState(tunnel);
    }

    private void setStateInternal(final Tunnel tunnel, @Nullable final Config config,
                                  final State state, @NonNull final String socketType,
                                  final int serverNameStrategy)
            throws Exception {
        Log.i(TAG, "Bringing tunnel " + tunnel.getName() + ' ' + state);

        if (state == State.UP) {
            if (config == null)
                throw new BackendException(Reason.TUNNEL_MISSING_CONFIG);

            if (currentTunnel != null) {
                Log.w(TAG, "Tunnel already up");
                return;
            }


            dnsRetry: for (int i = 0; i < DNS_RESOLUTION_RETRIES; ++i) {
                // Pre-resolve IPs so they're cached when building the userspace string
                for (final Peer peer : config.getPeers()) {
                    final InetEndpoint ep = peer.getEndpoint().orElse(null);
                    if (ep == null)
                        continue;
                    if (ep.getResolved().orElse(null) == null) {
                        if (i < DNS_RESOLUTION_RETRIES - 1) {
                            Log.w(TAG, "DNS host \"" + ep.getHost() + "\" failed to resolve; trying again");
                            Thread.sleep(1000);
                            continue dnsRetry;
                        } else
                            throw new BackendException(Reason.DNS_RESOLUTION_FAILURE, ep.getHost());
                    }
                }
                break;
            }

            // Build config
            final String goConfig = config.toWgUserspaceString();

            // The tunnel is a userspace netstack behind the local SOCKS5 proxy, so no VpnService TUN is
            // established; the interface addresses, peer allowed IPs and DNS servers are handed to Go instead
            ArrayList<String> allowedSrcAddresses = new ArrayList<>();
            for (final InetNetwork addr : config.getInterface().getAddresses()) {
                // We assume here that address is a single IP
                allowedSrcAddresses.add(addr.getAddress().getHostAddress());
            }

            ArrayList<String> allowedIps = new ArrayList<>();
            for (final Peer peer : config.getPeers()) {
                for (final InetNetwork addr : peer.getAllowedIps())
                    allowedIps.add(addr.getAddress().getHostAddress() + '/' + addr.getMask());
            }

            ArrayList<String> dnsServers = new ArrayList<>();
            for (final InetAddress addr : config.getInterface().getDnsServers())
                dnsServers.add(addr.getHostAddress());

            final int mtu = config.getInterface().getMtu().orElse(1280);

            Log.d(TAG, "Go backend " + WgAndroid.getVersion());
            try {
                WgAndroid.startTunnel(tunnel.getName(), goConfig, socketType, String.join(",", allowedSrcAddresses), String.join(",", allowedIps), String.join(",", dnsServers), serverNameStrategy, mtu);
            } catch (final Exception e) {
                final Exception be = new BackendException(Reason.GO_ACTIVATION_ERROR_CODE, -1);
                be.initCause(e);
                throw be;
            }

            currentTunnel = tunnel;
            currentConfig = config;
        } else {
            if (currentTunnel == null) {
                Log.w(TAG, "Tunnel already down");
                return;
            }
            currentTunnel = null;
            currentConfig = null;
            WgAndroid.stopTunnel();
        }

        tunnel.onStateChange(state);
    }
}
