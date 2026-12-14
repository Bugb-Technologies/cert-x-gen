package io.bugb.notesandroid;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;

/**
 * content://&lt;authority&gt;/notes: the signed-in user's notes. Exported; the flawed twin's
 * manifest guards it with nothing, the fixed twin's with a signature permission.
 */
// @comment -- "Deliberately flawed fixture: the flawed twin exports this provider unguarded, so any app reads the signed-in user's notes; the fixed twin requires a signature permission"
public class NotesProvider extends ContentProvider {
    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] args, String order) {
        MatrixCursor rows = new MatrixCursor(new String[] {"id", "owner", "body"});
        String who = Notes.user(getContext());
        if (who == null) return rows;
        String only = uri.getPathSegments().size() > 1 ? uri.getLastPathSegment() : null;
        for (String id : Notes.IDS) {
            if (who.equals(Notes.owner(id)) && (only == null || only.equals(id))) {
                rows.addRow(new Object[] {id, Notes.owner(id), Notes.body(id)});
            }
        }
        return rows;
    }

    @Override
    public String getType(Uri uri) {
        return "vnd.android.cursor.dir/vnd.io.bugb.note";
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("read-only");
    }

    @Override
    public int delete(Uri uri, String selection, String[] args) {
        throw new UnsupportedOperationException("read-only");
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] args) {
        throw new UnsupportedOperationException("read-only");
    }
}
