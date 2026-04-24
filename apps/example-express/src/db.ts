/**
 * In-Memory User Store
 *
 * This is a simple Map-based user store for the example app.
 * In a real application, replace this with a database (PostgreSQL, MongoDB, etc.).
 *
 * Stores users as { id, email, passwordHash, roles }.
 * Never stores plain-text passwords.
 */

export interface User {
  id: string;
  email: string;
  passwordHash: string;
  roles: string[];
}

/** In-memory user database. Maps email → User. */
const users = new Map<string, User>();

/** User DB operations */
export const db = {
  /** Find a user by email. */
  findByEmail(email: string): User | undefined {
    return users.get(email);
  },

  /** Find a user by ID. */
  findById(id: string): User | undefined {
    for (const user of users.values()) {
      if (user.id === id) return user;
    }
    return undefined;
  },

  /** Create a new user. Returns the created user. */
  create(user: User): User {
    users.set(user.email, user);
    return user;
  },

  /** Returns the total number of users. */
  count(): number {
    return users.size;
  },
};
