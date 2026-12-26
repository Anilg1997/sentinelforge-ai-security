import { Component } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { CommonModule } from '@angular/common';
import { Router } from '@angular/router';
import { AuthService } from '../core/auth.service';
import { ApiService } from '../core/api.service';

@Component({
  selector: 'app-login',
  standalone: true,
  imports: [FormsModule, CommonModule],
  template: `
    <div class="page">
      <h1>SentinelForge AI Security</h1>
      <p class="muted">Authorized security testing platform</p>
      <form (ngSubmit)="submit()" class="card">
        <label>Username</label>
        <input [(ngModel)]="username" name="username" required />
        <label>Password</label>
        <input [(ngModel)]="password" name="password" type="password" required />
        <button type="submit" [disabled]="loading">Sign in</button>
        <p class="error" *ngIf="error">{{ error }}</p>
      </form>
    </div>
  `,
  styles: [`
    .page { max-width: 360px; margin: 4rem auto; }
    .card { display: flex; flex-direction: column; gap: .75rem; padding: 1.5rem; border: 1px solid #ccd; border-radius: 8px; }
    label { font-size: .85rem; font-weight: 600; }
    input { padding: .5rem; border: 1px solid #ccd; border-radius: 6px; }
    button { padding: .6rem; background: #1f3864; color: #fff; border: none; border-radius: 6px; cursor: pointer; }
    button:disabled { opacity: .6; cursor: default; }
    .error { color: #b00020; margin: 0; }
    .muted { color: #555; margin-bottom: 1rem; }
  `]
})
export class LoginComponent {
  username = '';
  password = '';
  loading = false;
  error = '';

  constructor(private auth: AuthService, private api: ApiService, private router: Router) {}

  submit() {
    this.loading = true;
    this.error = '';
    this.api.login(this.username, this.password).subscribe({
      next: (res) => {
        this.auth.saveSession(res.token, res.username, res.role);
        this.router.navigate(['/dashboard']);
        this.loading = false;
      },
      error: (err) => {
        this.error = err?.error?.error ?? 'Login failed';
        this.loading = false;
      }
    });
  }
}
