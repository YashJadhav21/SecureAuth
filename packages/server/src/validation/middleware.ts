/**
 * Validation Middleware Factory
 *
 * Wraps Zod schemas into Express middleware that validates
 * req.body or req.params before the route handler runs.
 *
 * Security rules:
 *   1. NEVER echo submitted values back in error responses.
 *      A value like <script>alert(1)</script> must not appear in the 400 body.
 *      Only field names and error messages are returned.
 *   2. Validation errors use HTTP 400 (Bad Request), not 422.
 *      This is intentional — 400 is appropriate for malformed requests.
 *   3. All fields with errors are reported at once (not first-error-only).
 *      This reduces round trips for clients building forms.
 *
 * Error response format:
 * {
 *   "error": {
 *     "code": "VALIDATION_ERROR",
 *     "message": "Invalid request body",
 *     "fields": {
 *       "email": "Invalid email address",
 *       "password": "Password must be at least 8 characters"
 *     }
 *   }
 * }
 */

import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { type ZodSchema, ZodError } from 'zod';

/**
 * Creates Express middleware that validates req.body against a Zod schema.
 *
 * On success: req.body is replaced with the parsed (and transformed) value.
 *   This means email normalization (lowercase + trim) happens automatically.
 *
 * On failure: returns 400 with structured field errors.
 *   IMPORTANT: the submitted input value is NEVER included in the response.
 */
export function validateBody<T>(schema: ZodSchema<T>): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const result = schema.safeParse(req.body);

    if (!result.success) {
      const fields = formatZodErrors(result.error);
      res.status(400).json({
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Invalid request body',
          fields,
        },
      });
      return;
    }

    // Replace req.body with the parsed/transformed value
    // (Zod transforms like .trim() and .toLowerCase() are applied here)
    req.body = result.data;
    next();
  };
}

/**
 * Creates Express middleware that validates req.params against a Zod schema.
 *
 * On success: req.params is replaced with the parsed value.
 * On failure: returns 400 with structured field errors.
 */
export function validateParams<T>(schema: ZodSchema<T>): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const result = schema.safeParse(req.params);

    if (!result.success) {
      const fields = formatZodErrors(result.error);
      res.status(400).json({
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Invalid request parameters',
          fields,
        },
      });
      return;
    }

    req.params = result.data as Record<string, string>;
    next();
  };
}

/**
 * Converts a ZodError into a flat { fieldName: firstErrorMessage } map.
 *
 * Security: only the field path and error message are included.
 * The submitted value (error.received) is deliberately excluded.
 */
function formatZodErrors(error: ZodError): Record<string, string> {
  const fields: Record<string, string> = {};
  for (const issue of error.issues) {
    const path = issue.path.join('.');
    if (path && !fields[path]) {
      // Only take the FIRST error per field to keep the response clean
      fields[path] = issue.message;
    }
  }
  return fields;
}
