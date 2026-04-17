import { useEffect, useState } from 'react';
import { onSnapshot, QuerySnapshot, addDoc, DocumentReference, deleteDoc, doc, updateDoc } from 'firebase/firestore';
import { usersRef, User } from '@/services/firestore';
import { Timestamp } from 'firebase/firestore';

/**
 * Return type for real-time user hook
 */
export interface UseUsersResult {
  users: User[];
  loading: boolean;
  error: Error | null;
}

/**
 * Return type for CRUD user hooks
 */
export interface UseUserMutationResult {
  loading: boolean;
  error: Error | null;
}

/**
 * Real-time hook for all users (live updates from Firestore)
 */
export function useUsers(): UseUsersResult {
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<Error | null>(null);

  useEffect(() => {
    setLoading(true);
    const unsubscribe = onSnapshot(
      usersRef,
      (snapshot: QuerySnapshot) => {
        const data: User[] = snapshot.docs.map(doc => ({
          id: doc.id,
          ...doc.data() as User // Cast data to User type
        }));
        // NOTE: Do NOT log `data` here — it contains passwordHash values and
        // any other sensitive user fields. Logging them would expose every
        // stored credential hash to the browser console.
        setUsers(data);
        setLoading(false);
      },
      (err) => {
        console.error('Error loading users:', err);
        setError(err);
        setLoading(false);
      }
    );

    // Cleanup subscription on unmount
    return () => unsubscribe();
  }, []);

  return { users, loading, error };
}

/**
 * Add a new user
 */
export function useAddUser(): UseUserMutationResult & { addUser: (user: Omit<User, 'id'>) => Promise<DocumentReference<User>> } {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<Error | null>(null);

  const addUser = async (user: Omit<User, 'id'>) => {
    setLoading(true);
    setError(null);
    try {
      // Refuse to create a user without a real password hash. Callers are
      // responsible for producing a bcrypt hash via `hashPassword` before
      // invoking this hook — we previously defaulted missing values to the
      // literal string 'placeholder-hash', which meant any row created this
      // way accepted the plaintext password "placeholder-hash" at login.
      if (!user.passwordHash || typeof user.passwordHash !== 'string') {
        throw new Error('passwordHash is required when creating a user');
      }
      const userToAdd = {
        ...user,
        username: user.username || '',
        passwordHash: user.passwordHash,
        fullName: user.fullName || '',
        role: user.role || 'volunteer',
        isActive: user.isActive === undefined ? true : user.isActive,
        createdAt: user.createdAt || Timestamp.now(),
      } as Omit<User, 'id'>;
      const docRef = await addDoc(usersRef, userToAdd);
      return docRef as DocumentReference<User>;
    } catch (err) {
      setError(err as Error);
      throw err; // Re-throw the error to be caught by the caller
    } finally {
      setLoading(false);
    }
  };

  return { addUser, loading, error };
}

/**
 * Update a user by ID
 */
export function useUpdateUser(): UseUserMutationResult & { updateUser: (id: string, updates: Partial<Omit<User, 'id'>>) => Promise<void> } {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<Error | null>(null);

  const updateUser = async (id: string, updates: Partial<Omit<User, 'id'>>) => {
    setLoading(true);
    setError(null);
    try {
      const ref = doc(usersRef, id);
      await updateDoc(ref, updates);
    } catch (err) {
      setError(err as Error);
      throw err;
    } finally {
      setLoading(false);
    }
  };

  return { updateUser, loading, error };
}

/**
 * Delete a user by ID
 */
export function useDeleteUser(): UseUserMutationResult & { deleteUser: (id: string) => Promise<void> } {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<Error | null>(null);

  const deleteUser = async (id: string) => {
    setLoading(true);
    setError(null);
    try {
      const ref = doc(usersRef, id);
      await deleteDoc(ref);
    } catch (err) {
      setError(err as Error);
    } finally {
      setLoading(false);
    }
  };

  return { deleteUser, loading, error };
}    