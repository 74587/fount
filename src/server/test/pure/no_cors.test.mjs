/**
 * no-cors 请求头、目标校验与流式转发测试。
 */
/* global Deno */
import { networkInterfaces } from 'node:os'
import { PassThrough, Readable } from 'node:stream'
import { assertEquals } from 'jsr:@std/assert'

import { buildUpstreamHeaders, createNoCorsHandler, isNoCorsPath, isRestrictedIp } from '../../no_cors.mjs'

Deno.test('isNoCorsPath only matches exact route', () => {
	assertEquals(isNoCorsPath('/api/no-cors'), true)
	assertEquals(isNoCorsPath('/api/no-cors/'), false)
	assertEquals(isNoCorsPath('/api/ping'), false)
})

Deno.test('buildUpstreamHeaders forwards Range and No-Cors-* injects Cookie/Authorization', () => {
	const headers = buildUpstreamHeaders(/** @type {any} */{
		headers: {
			range: 'bytes=0-99',
			'content-type': 'application/octet-stream',
			cookie: 'fount_session=secret',
			'fount-apikey': 'leak',
			authorization: 'Bearer fount-token',
			'no-cors-cookie': 'a=1; b=2',
			'no-cors-authorization': 'Bearer upstream',
			'no-cors-x-custom': 'yes',
			'no-cors-content-length': '999',
			'no-cors-host': 'evil.example',
			'x-random': 'nope',
			host: 'localhost:9999',
			connection: 'keep-alive',
		},
	})
	assertEquals(headers.get('range'), 'bytes=0-99')
	assertEquals(headers.get('content-type'), 'application/octet-stream')
	assertEquals(headers.get('cookie'), 'a=1; b=2')
	assertEquals(headers.get('authorization'), 'Bearer upstream')
	assertEquals(headers.get('x-custom'), 'yes')
	assertEquals(headers.get('host'), null)
	assertEquals(headers.has('content-length'), false)
	assertEquals(headers.has('fount-apikey'), false)
	assertEquals(headers.has('connection'), false)
	assertEquals(headers.has('x-random'), false)
})

Deno.test('isRestrictedIp rejects special IPv4 networks and malformed addresses', () => {
	for (const ip of [
		'0.1.2.3', '10.255.255.255', '100.64.0.0', '100.127.255.255', '127.42.0.1',
		'169.254.169.254', '172.16.0.0', '172.31.255.255', '192.0.0.1', '192.0.2.42',
		'192.168.1.1', '198.18.0.1', '198.19.255.255', '198.51.100.8', '203.0.113.1',
		'224.0.0.0', '239.255.255.255', '240.0.0.1', '255.255.255.255',
		'', 'example.org', '999.1.1.1', '1.2.3', '1::2::3', '::ffff:999.0.0.1', null,
	]) assertEquals(isRestrictedIp(ip), true, String(ip))
	for (const ip of ['8.8.8.8', '1.1.1.1', '100.63.255.255', '100.128.0.0', '172.15.255.255', '172.32.0.0', '198.20.0.1'])
		assertEquals(isRestrictedIp(ip), false, ip)
})

Deno.test('isRestrictedIp normalizes IPv6 and checks embedded IPv4 and local interfaces', () => {
	for (const ip of [
		'::', '::1', '0:0:0:0:0:0:0:1', '100::abcd', '2001:DB8::1', 'fc00::1', 'fdff::1',
		'FE80::1%eth0', 'febf::1', 'fec0::1', 'feff::1', 'ff02::1',
		'::ffff:127.0.0.1', '::FFFF:7f00:1', '0:0:0:0:0:ffff:7f00:1', '::127.0.0.1',
		'::a00:1', '64:ff9b::169.254.169.254', '64:ff9b:1::c0a8:1', '64:ff9b:1:7f00:1::',
		'2002:7f00:1::', '2002:a9fe:a9fe::1', '2001:0::1', '2001:10::1', '2001:20::1',
	]) assertEquals(isRestrictedIp(ip), true, ip)
	for (const ip of [
		'2606:4700:4700::1111', '2001:4860:4860::8888%2', '::ffff:8.8.8.8', '::808:808',
		'64:ff9b::808:808', '64:ff9b:1::808:808', '64:ff9b:1:808:8:800::', '2002:808:808::1',
	]) assertEquals(isRestrictedIp(ip), false, ip)
	for (const { address } of Object.values(networkInterfaces()).flat())
		assertEquals(isRestrictedIp(address), true, address)
	assertEquals(isRestrictedIp('::ffff:8.8.8.8', new Set(['8.8.8.8'])), true)
})

/** 用内存流记录 DNS、上游调用和客户端响应。 */
async function request({
	url = 'https://first.example/start',
	method = 'GET',
	headers = {},
	lookup = () => [{ address: '8.8.8.8' }],
	respond = () => new Response(null),
	maxRedirects,
	dnsTimeoutMs,
} = {}) {
	const calls = []
	const hosts = []
	const handler = createNoCorsHandler({
		maxRedirects,
		dnsTimeoutMs,
		lookup: async (host, options) => {
			assertEquals(options, { all: true })
			hosts.push(host)
			return await lookup(host)
		},
		fetchImpl: async (href, init, address) => {
			assertEquals(init.redirect, 'manual')
			calls.push({ href, ...init, address })
			return await respond(calls.length, init)
		},
	})
	const req = Object.assign(Readable.from([new TextEncoder().encode('payload')]), { query: { url }, headers, method })
	const output = new Headers()
	const res = Object.assign(new PassThrough(), {
		status(code) {
			this.statusCode = code
			return this
		},
		json(value) {
			this.end(JSON.stringify(value))
		},
		append: (name, value) => output.append(name, value),
		setHeader: (name, value) => output.set(name, value),
	})
	let body = ''
	res.setEncoding('utf8')
	res.on('data', chunk => body += chunk)
	await handler(req, res)
	return { status: res.statusCode, headers: output, body, calls, hosts }
}

Deno.test('document and executable requests are denied before lookup or fetch', async () => {
	for (const headers of [
		{ 'Sec-Fetch-Mode': 'NaViGaTe', 'sec-fetch-dest': 'empty' },
		{ 'sec-fetch-dest': ['empty', 'document'], 'x-multi': ['a', 'b'], 'x-empty': undefined },
		...[
			'Document', 'nested-document', 'IFRAME', 'frame', 'fencedframe',
			'embed', 'object', 'xslt', 'script', 'worker', 'sharedworker', 'serviceworker',
		].map(dest => ({ 'sec-fetch-dest': dest })),
	]) {
		const result = await request({ headers })
		assertEquals(result.status, 403)
		assertEquals(result.hosts, [])
		assertEquals(result.calls, [])
	}
})

Deno.test('embed fetch streams HTML with local security headers and strips encoding mismatch headers', async () => {
	for (const mode of ['cors', 'same-origin']) {
		const result = await request({
			headers: { 'sec-fetch-mode': mode, 'sec-fetch-dest': 'empty', 'x-dup': ['a', 'b'], 'x-undef': undefined },
			respond: () => new Response('<title>preview</title>', {
				headers: [
					['Content-Type', 'text/html; charset=utf-8'],
					['Content-Encoding', 'gzip'],
					['Content-Length', '9999'],
					['Set-Cookie', 'a=1'], ['Set-Cookie', 'b=2'],
					['Clear-Site-Data', '"cookies", "storage"'],
					['Strict-Transport-Security', 'max-age=31536000; includeSubDomains'],
					['Content-Security-Policy', 'sandbox allow-scripts'],
					['Content-Security-Policy-Report-Only', 'report-uri /log'],
					['X-Content-Type-Options', 'invalid'], ['X-Frame-Options', 'SAMEORIGIN'],
					['X-No-Cors-Final-Url', 'https://fake.example/'],
				],
			}),
		})
		assertEquals(result.status, 200)
		assertEquals(result.body, '<title>preview</title>')
		assertEquals(Object.fromEntries(result.headers), {
			'content-type': 'text/html; charset=utf-8',
			'content-security-policy': 'sandbox',
			'x-content-type-options': 'nosniff',
			'x-frame-options': 'DENY',
		})
	}
	const plain = await request({
		respond: () => new Response('hello', { headers: { 'Content-Length': '5' } }),
	})
	assertEquals(plain.headers.get('content-length'), '5')
})

Deno.test('target validation rejects invalid URLs, localhost and non-public literals without DNS', async () => {
	for (const url of [
		'bad url', 'file:///tmp/test', 'ftp://example.org/', 'http://LOCALHOST.', 'http://sub.localhost',
		'http://127.1', 'http://2130706433', 'https://10.0.0.1', 'http://169.254.169.254',
		'http://[::1]', 'http://[::ffff:7f00:1]', 'http://[fd00::1]', 'http://./',
	]) {
		const result = await request({ url })
		assertEquals(result.status, url.startsWith('http') ? 403 : 400, url)
		assertEquals(result.hosts, [])
		assertEquals(result.calls, [])
	}
	const result = await request({ url: 'https://[2606:4700:4700::1111]/' })
	assertEquals(result.hosts, [])
	assertEquals(result.calls[0].address, '2606:4700:4700::1111')
})

Deno.test('DNS fails closed on errors, empty answers, malformed and mixed addresses', async () => {
	for (const [lookup, status] of [
		[() => Promise.reject(new Error('lookup failed')), 502],
		[() => [], 502],
		[() => [{ address: 'invalid' }], 403],
		[() => [{ address: '192.168.0.1' }], 403],
		[() => [{ address: '8.8.8.8' }, { address: '::ffff:10.0.0.1' }], 403],
	]) {
		const result = await request({ url: 'https://Target.Example./', lookup })
		assertEquals(result.status, status)
		assertEquals(result.hosts, ['target.example'])
		assertEquals(result.calls, [])
	}
})

Deno.test('a stalled DNS lookup returns 502 without fetching', async () => {
	const result = await request({ dnsTimeoutMs: 20, lookup: () => new Promise(() => {}) })
	assertEquals(result.status, 502)
	assertEquals(result.calls, [])
})

Deno.test('upstream network failure returns 502 without leaking details', async () => {
	const result = await request({ respond: () => Promise.reject(new Error('connect ECONNREFUSED internal')) })
	assertEquals(result.status, 502)
	assertEquals(JSON.parse(result.body), { message: 'upstream request failed' })
})

function redirect(location, status = 302) {
	return new Response('redirect', { status, headers: { location } })
}

Deno.test('GET and HEAD validate five hops, cancel bodies and drop credentials across origins', async () => {
	for (const method of ['GET', 'HEAD']) {
		const redirects = [
			redirect('/next', 301), redirect('https://other.example/', 302), redirect('/a', 303),
			redirect('/b', 307), redirect('https://first.example/final', 308),
		]
		const result = await request({
			method,
			headers: { 'no-cors-cookie': 'a=1', 'no-cors-authorization': 'Bearer token', range: 'bytes=0-10' },
			respond: index => redirects[index - 1] ?? new Response(null),
		})
		assertEquals(result.status, 200)
		assertEquals(result.hosts, ['first.example', 'first.example', 'other.example', 'other.example', 'other.example', 'first.example'])
		assertEquals(result.headers.get('x-no-cors-final-url'), 'https://first.example/final')
		assertEquals(result.calls[1].href, 'https://first.example/next')
		for (const [index, call] of result.calls.entries()) {
			assertEquals(call.method, method)
			assertEquals(call.address, '8.8.8.8')
			assertEquals(call.headers.get('cookie'), index < 2 ? 'a=1' : null)
			assertEquals(call.headers.get('authorization'), index < 2 ? 'Bearer token' : null)
			assertEquals(call.headers.get('range'), 'bytes=0-10')
		}
		for (const response of redirects) assertEquals(response.bodyUsed, true)
	}
})

Deno.test('redirects to restricted, changed DNS or invalid targets never reach fetch', async () => {
	for (const [location, status] of [
		['http://127.0.0.1', 403], ['http://169.254.169.254', 403], ['https://private.example', 403],
		['/same-host', 403], ['file:///tmp/test', 400], ['http://[', 502],
	]) {
		let first = true
		const result = await request({
			lookup: () => {
				const address = first ? '1.1.1.1' : '10.0.0.1'
				first = false
				return [{ address }]
			},
			respond: () => redirect(location),
		})
		assertEquals(result.status, status, location)
		assertEquals(result.calls.length, 1)
	}
})

Deno.test('redirect loops stop at the configured limit', async () => {
	for (const maxRedirects of [undefined, 0, 2]) {
		const result = await request({ maxRedirects, respond: () => redirect('/start') })
		assertEquals(result.status, 502)
		assertEquals(JSON.parse(result.body), { message: 'too many redirects' })
		assertEquals(result.calls.length, (maxRedirects ?? 5) + 1)
	}
})

Deno.test('POST validates its initial target and streams once without following redirects', async () => {
	const blocked = await request({ method: 'POST', url: 'http://[::1]' })
	assertEquals(blocked.status, 403)
	assertEquals(blocked.calls.length, 0)
	const result = await request({
		method: 'POST',
		respond: async (index, init) => {
			assertEquals(await new Response(init.body).text(), 'payload')
			return redirect('/other', 307)
		},
	})
	assertEquals(result.status, 307)
	assertEquals(result.calls.length, 1)
	assertEquals(result.headers.get('location'), '/other')
	assertEquals(result.body, 'redirect')
})
