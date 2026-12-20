"""Administratorski prikaz formata, šifrovanih kopija i rollback-a."""

import sqlite3
from flask import abort, flash, g, redirect, render_template, request, url_for
from backups import SCOPES
from format_contracts import load_contract


def register_backups(app, service, key_gate, admin_required):
    @app.get('/formats')
    @admin_required
    def format_contract_view():
        return render_template('formats.html', contract=load_contract())

    @app.route('/backups', methods=['GET', 'POST'])
    @admin_required
    def backups_view():
        if request.method == 'POST':
            scope = request.form.get('scope', 'school')
            if scope not in SCOPES:
                abort(400)
            if not key_gate.available():
                flash('Unlock Key security before creating a backup.', 'error')
                return redirect(url_for('key_security'))
            try:
                service.create(scope, g.user['id'], reason='Manual snapshot')
                flash('Encrypted dataset backup created. Keys are not included.', 'success')
            except (OSError, ValueError, sqlite3.Error):
                flash('Backup failed. Check source files, key and local permissions.', 'error')
            return redirect(url_for('backups_view'))
        return render_template('backups.html', backups=service.list(), scopes=SCOPES,
                               active={scope: service.active(scope) for scope in SCOPES})

    @app.post('/backups/<backup_id>/restore')
    @admin_required
    def rollback_view(backup_id):
        if request.form.get('confirm') != 'restore':
            abort(400)
        if not key_gate.available():
            flash('Unlock Key security before rollback.', 'error')
            return redirect(url_for('key_security'))
        try:
            result = service.restore(backup_id, g.user['id'])
        except (OSError, ValueError, sqlite3.Error):
            flash('Rollback rejected or could not complete. Check the matching key, backup, trusted policy and local permissions. Keep any safety backup.', 'error')
            return redirect(url_for('backups_view'))
        flash('Rollback completed. A safety backup was created first; saved history and user accounts were preserved.', 'success')
        if result['active_id']:
            if result['scope'] == 'school':
                return redirect(url_for('run_detail', run_id=result['active_id']))
            return redirect(url_for('lab_result', lab_id=result['active_id']))
        flash('This snapshot had no active test dataset. Source restored; later runs remain in history.', 'success')
        return redirect(url_for('backups_view'))
