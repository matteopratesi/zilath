/*
 * Copyright (C) 2026 Matteo Pratesi
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
package dev.zilath.verifier.spring

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.web.filter.OncePerRequestFilter

/**
 * Answers 415 to a `multipart/` body on the wallet endpoints before anything reads it.
 *
 * The controller takes forms only, but Spring parses a multipart body before it looks at
 * what a handler consumes, and the container writes the parts to temporary files: what a
 * wallet sends about its holder reached the disk on its way to a refusal. Ordered first, so
 * that no other filter reads the parameters, which parses the body as well.
 */
internal class MultipartRefusalFilter : OncePerRequestFilter() {
    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
    ) {
        if (request.contentType?.startsWith("multipart/", ignoreCase = true) != true) {
            filterChain.doFilter(request, response)
            return
        }
        response.status = HttpStatus.UNSUPPORTED_MEDIA_TYPE.value()
        response.contentType = MediaType.APPLICATION_JSON_VALUE
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store")
        response.setHeader(HttpHeaders.PRAGMA, "no-cache")
        response.setHeader(HttpHeaders.ACCEPT, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
        response.outputStream.write(BODY.toByteArray())
    }

    private companion object {
        const val BODY = """{"error":"invalid_request","error_description":"the content type is not supported"}"""
    }
}
