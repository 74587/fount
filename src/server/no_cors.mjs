/**
 * 已认证用户的通用 no-CORS 中转：双向流式转发，支持任意方法 / Range / 自定义头。
 */
import { lookup as dnsLookup } from 'node:dns/promises'
import { isIP } from 'node:net'
import { networkInterfaces } from 'node:os'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { Agent, buildConnector, fetch as upstreamFetch } from 'npm:undici'

import { with_timeout } from '../scripts/await_timeout.mjs'

const HOP_BY_HOP = new Set([
	'connection',
	'keep-alive',
	'proxy-authenticate',
	'proxy-authorization',
	'te',
	'trailers',
	'transfer-encoding',
	'upgrade',
])

/** 不转发给上游的本机连接头（含 fount 会话 Cookie / API key）。 */
const FOUNT_LOCAL = new Set([
	'host',
	'cookie',
	'fount-apikey',
	'content-length',
])

/**
 * 默认同名转发的请求头（Range 断点、条件请求、Content-Type 等）。
 * Cookie / Authorization 等敏感头须用 `No-Cors-*` 注入，避免把 fount 会话泄露给上游。
 */
const FORWARD_REQ = new Set([
	'accept',
	'accept-language',
	'content-type',
	'user-agent',
	'referer',
	'range',
	'if-range',
	'if-match',
	'if-none-match',
	'if-modified-since',
	'if-unmodified-since',
	'cache-control',
	'pragma',
])

const NO_CORS_PREFIX = 'no-cors-'

/**
 * @param {import('npm:express').Request} req 入站请求
 * @returns {Headers} 上游请求头
 */
export function buildUpstreamHeaders(req) {
	const headers = new Headers()
	for (const [key, value] of Object.entries(req.headers)) {
		if (value == null) continue
		const lower = key.toLowerCase()
		const text = Array.isArray(value) ? value.join(', ') : String(value)
		if (lower.startsWith(NO_CORS_PREFIX)) {
			const name = lower.slice(NO_CORS_PREFIX.length)
			if (!name || HOP_BY_HOP.has(name) || name === 'host' || name === 'content-length') continue
			headers.set(name, text)
			continue
		}
		if (FOUNT_LOCAL.has(lower) || HOP_BY_HOP.has(lower)) continue
		if (!FORWARD_REQ.has(lower)) continue
		headers.set(lower, text)
	}
	return headers
}

const LOCAL_RESPONSE_HEADERS = new Set([
	'set-cookie',
	'clear-site-data',
	'strict-transport-security',
	'content-security-policy',
	'content-security-policy-report-only',
	'x-content-type-options',
	'x-frame-options',
	'x-no-cors-final-url',
])

/** 仅保留上游内容头和非本地策略头；上游已自动解压时移除编码与压缩长度头。 */
function writeResponseHeaders(upstreamHeaders, res) {
	const encoded = upstreamHeaders.has('content-encoding')
	for (const [key, value] of upstreamHeaders) {
		const lower = key.toLowerCase()
		if (HOP_BY_HOP.has(lower) || LOCAL_RESPONSE_HEADERS.has(lower)) continue
		if (lower === 'content-encoding' || (encoded && lower === 'content-length')) continue
		res.append(key, value)
	}
	res.setHeader('Content-Security-Policy', 'sandbox')
	res.setHeader('X-Content-Type-Options', 'nosniff')
	res.setHeader('X-Frame-Options', 'DENY')
}

/** 用 URL 解析器统一 IPv6 的大小写、零压缩和点分尾段。 */
function normalizeIp(address) {
	if (typeof address !== 'string') return ''
	const ip = address.includes(':') ? address.split('%', 1)[0] : address
	if (isIP(ip) === 4) return ip
	if (isIP(ip) !== 6) return ''
	return new URL(`http://[${ip}]/`).hostname.slice(1, -1)
}

/** 将规范化的 IPv6 展开为八个 16 位分组。 */
function ipv6Groups(ip) {
	const [left, right] = ip.split('::')
	const head = left ? left.split(':') : []
	const tail = right ? right.split(':') : []
	return [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail].map(group => parseInt(group, 16))
}

function restrictedIPv4(ip) {
	const [a, b, c] = ip.split('.').map(Number)
	return a === 0 || a === 10 || a === 127 || a >= 224
		|| (a === 100 && b >= 64 && b <= 127)
		|| (a === 169 && b === 254)
		|| (a === 172 && b >= 16 && b <= 31)
		|| (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99)))
		|| (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100)))
		|| (a === 203 && b === 0 && c === 113)
}

function localAddresses() {
	return new Set(Object.values(networkInterfaces()).flat().map(entry => normalizeIp(entry?.address)))
}

/** 拒绝无效、非公网及本机地址，隧道地址同时检查内嵌 IPv4。 */
export function isRestrictedIp(address, local = localAddresses()) {
	const ip = normalizeIp(address)
	if (!ip || local.has(ip)) return true
	if (!ip.includes(':')) return restrictedIPv4(ip)

	const [a, b, c, d, e, f, g, h] = ipv6Groups(ip)
	const embedded = (high, low) => isRestrictedIp([high >> 8, high & 255, low >> 8, low & 255].join('.'), local)
	if (!(a || b || c || d || e) && (f === 0 || f === 0xffff)) return embedded(g, h)
	if (a === 0x64 && b === 0xff9b) {
		if (!(c || d || e || f)) return embedded(g, h)
		// 本地 NAT64 /48 可按 RFC 6052 跨 u 字节嵌入，或使用末尾 32 位。
		if (c === 1) {
			if (!(d || e || f)) return embedded(g, h)
			if (g || h) return true
			return embedded(d, ((e & 255) << 8) | (f >> 8))
		}
	}
	if (a === 0x2002) return embedded(b, c)
	// 其余只接受全球单播 2000::/3，排除 Teredo、ORCHID、文档与基准测试前缀。
	return (a & 0xe000) !== 0x2000
		|| (a === 0x2001 && (b === 0 || b === 2 || b === 0xdb8 || (b & 0xfff0) === 0x10 || (b & 0xfff0) === 0x20))
		|| (a === 0x3fff && b < 0x1000)
}

const FORBIDDEN_DESTINATIONS = new Set([
	'document',
	'nested-document',
	'iframe',
	'frame',
	'fencedframe',
	'embed',
	'object',
	'xslt',
	'script',
	'worker',
	'sharedworker',
	'serviceworker',
])
const REDIRECTS = new Set([301, 302, 303, 307, 308])
const MAX_REDIRECTS = 5
const DNS_TIMEOUT_MS = 5000

/** 从 Express 请求头按名不区分大小写提取逗号分隔的小写标记。 */
function headerTokens(headers, name) {
	const tokens = []
	for (const [key, value] of Object.entries(headers || {})) {
		if (value == null || key.toLowerCase() !== name) continue
		const list = Array.isArray(value) ? value : [value]
		for (const item of list)
			for (const token of String(item).split(',')) {
				const trimmed = token.trim().toLowerCase()
				if (trimmed) tokens.push(trimmed)
			}
	}
	return tokens
}

/** 每跳检查全部解析结果，返回用于建立连接的公网地址。 */
async function validateTargetUrl(url, lookup, dnsTimeoutMs) {
	if (url.protocol !== 'http:' && url.protocol !== 'https:')
		return { status: 400, message: 'only http(s) URLs are allowed' }
	const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '')
	const forbidden = { status: 403, message: 'restricted target' }
	if (!host || host === 'localhost' || host.endsWith('.localhost')) return forbidden
	let addresses
	try {
		addresses = isIP(host) ? [{ address: host }] : await with_timeout(dnsTimeoutMs, lookup(host, { all: true }))
	}
	catch {
		return { status: 502, message: 'DNS lookup failed' }
	}
	if (!addresses?.length) return { status: 502, message: 'DNS lookup failed' }
	const local = localAddresses()
	if (addresses.some(entry => isRestrictedIp(entry?.address, local))) return forbidden
	return { address: normalizeIp(addresses[0].address) }
}

/** 固定连接地址以防 DNS 重绑定，保留原始 Host 和 TLS 服务名。 */
async function fetchPublic(url, init, address) {
	const connect = buildConnector({})
	const dispatcher = new Agent({
		connect: (options, callback) => connect({ ...options, hostname: address }, callback),
	})
	try {
		return await upstreamFetch(url, { ...init, dispatcher })
	}
	finally {
		// 等待在途响应流结束后释放连接。
		void dispatcher.close().catch(() => {})
	}
}

/** 可注入 DNS 与传输实现，测试无需联网。 */
export function createNoCorsHandler({ lookup = dnsLookup, fetchImpl = fetchPublic, maxRedirects = MAX_REDIRECTS, dnsTimeoutMs = DNS_TIMEOUT_MS } = {}) {
	/** 双向流式转发，不缓冲整包 body。 */
	return async function handleNoCors(req, res) {
		const modes = headerTokens(req.headers, 'sec-fetch-mode')
		const dests = headerTokens(req.headers, 'sec-fetch-dest')
		if (modes.includes('navigate') || dests.some(dest => FORBIDDEN_DESTINATIONS.has(dest))) {
			res.status(403).json({ message: 'document requests are forbidden' })
			return
		}
		let parsed
		try {
			parsed = new URL(String(req.query.url || ''))
		}
		catch {
			res.status(400).json({ message: 'invalid url' })
			return
		}

		const method = req.method.toUpperCase()
		const hasBody = method !== 'GET' && method !== 'HEAD'
		const controller = new AbortController()
		const onAbort = () => {
			if (!res.writableEnded) controller.abort()
		}
		req.on('aborted', onAbort)
		res.on('close', onAbort)

		let currentUrl = parsed
		let headers = buildUpstreamHeaders(req)
		let upstream
		for (let redirects = 0; ; redirects++) {
			const target = await validateTargetUrl(currentUrl, lookup, dnsTimeoutMs)
			if (controller.signal.aborted) return
			if (target.status) {
				res.status(target.status).json({ message: target.message })
				return
			}
			const init = { method, headers, signal: controller.signal, redirect: 'manual' }
			if (hasBody) {
				init.body = Readable.toWeb(req)
				init.duplex = 'half'
			}
			try {
				upstream = await fetchImpl(currentUrl.href, init, target.address)
			}
			catch (error) {
				if (controller.signal.aborted || error?.name === 'AbortError') return
				res.status(502).json({ message: 'upstream request failed' })
				return
			}
			if (hasBody || !REDIRECTS.has(upstream.status)) break
			const location = upstream.headers.get('location')
			if (location == null) break
			await upstream.body?.cancel?.().catch(() => {})
			if (redirects >= maxRedirects) {
				res.status(502).json({ message: 'too many redirects' })
				return
			}
			let nextUrl
			try {
				nextUrl = new URL(location, currentUrl)
			}
			catch {
				res.status(502).json({ message: 'invalid redirect url' })
				return
			}
			if (nextUrl.origin !== currentUrl.origin) {
				headers = new Headers(headers)
				headers.delete('authorization')
				headers.delete('cookie')
			}
			currentUrl = nextUrl
		}

		res.status(upstream.status)
		writeResponseHeaders(upstream.headers, res)
		if (currentUrl.href !== parsed.href) res.setHeader('X-No-Cors-Final-Url', currentUrl.href)
		if (method === 'HEAD' || !upstream.body) {
			res.end()
			return
		}
		try {
			await pipeline(Readable.fromWeb(upstream.body), res)
		}
		catch (error) {
			if (controller.signal.aborted || error?.code === 'ERR_STREAM_PREMATURE_CLOSE') return
			if (!res.writableEnded) res.destroy()
		}
	}
}

export const handleNoCors = createNoCorsHandler()

/**
 * @param {string} path 请求路径
 * @returns {boolean} 是否为 no-cors 路由（跳过 body 解析中间件）
 */
export function isNoCorsPath(path) {
	return path === '/api/no-cors'
}
