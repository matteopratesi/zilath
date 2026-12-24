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
package dev.zilath.verifier.openid4vp

import java.util.logging.Handler
import java.util.logging.Level
import java.util.logging.LogRecord
import java.util.logging.Logger

/** The warnings the library logs while [action] runs, through `System.Logger` and so `java.util.logging`. */
internal fun warningsDuring(action: () -> Unit): List<String> {
    val messages = mutableListOf<String>()
    val handler =
        object : Handler() {
            override fun publish(record: LogRecord) {
                if (record.level == Level.WARNING) messages.add(record.message)
            }

            override fun flush() = Unit

            override fun close() = Unit
        }
    val logger = Logger.getLogger("dev.zilath")
    logger.addHandler(handler)
    try {
        action()
    } finally {
        logger.removeHandler(handler)
    }
    return messages
}
