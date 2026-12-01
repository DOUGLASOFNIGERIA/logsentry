# LinkedIn submission: Week 2

GitHub repo: **https://github.com/DOUGLASOFNIGERIA/logsentry**

The Week 2 demo images are ready in `screenshots/week2/`:

- `screenshots/week2/01-config.png` — the detection settings and
  `detect_bursts()` code
- `screenshots/week2/02-detection.png` — the run: top 5 IPs, 2 burst alerts,
  2 "not flagged" lines, and the password-spray alert
- `screenshots/week2/03-tests.png` — all 13 pytest tests passing

## 1. GitHub (done)

Week 2 is committed and pushed to `main`. Week 1 is preserved at the `week1`
tag: https://github.com/DOUGLASOFNIGERIA/logsentry/tree/week1

## 2. Post on LinkedIn

1. Open https://www.linkedin.com/feed/ and start a post.
2. Copy the caption from `linkedin_caption_week2.txt`.
3. Upload the three PNGs from `screenshots/week2/`.
4. Tag `@SkillMe`.
5. Click **Post**.

Tip: `linkedin_share_url_week2.txt` contains a composer URL with the caption
already filled in. Open it from PowerShell with:

```powershell
Start-Process (Get-Content .\linkedin_share_url_week2.txt)
```

If LinkedIn ignores the prefilled text, paste the caption manually.

Suggested caption (same as the one SkillMe shows, plus the GitHub link):

> 🚀 Week 2 of my remote cybersecurity internship at @SkillMe is done! Here's my milestone for 'LogSentry Brute-force Login Detector'.
>
> What I did in Week 2
> • Implemented brute-force detection with a sliding time window in Python
> • Made detection thresholds configurable
> • Wrote tests for both suspicious and normal login patterns
>
> Here's a quick demo of it running 👇
>
> GitHub: https://github.com/DOUGLASOFNIGERIA/logsentry
>
> We're hiring tech interns. Apply for the remote cybersecurity internship at SkillMe: https://www.skill-me-intern.in/internships/cybersecurity?utm_source=linkedin&utm_medium=student_post&utm_campaign=week2&utm_content=cyber
>
> #SkillMe #CybersecurityInternship #Internship #CyberSecurity #BuildInPublic #LearningByDoing #TechInternship

## 3. Submit the post link

On your published LinkedIn post, click `...` → **Copy link to post**, then
paste that URL into the Week 2 box on the internship dashboard and click
**Submit for Review**.

The dashboard note says: GitHub, Figma, notebook or live-site links go
inside the post, not in the submission box. Only the LinkedIn post URL goes
in the box.
