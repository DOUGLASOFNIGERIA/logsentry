# LinkedIn submission

GitHub repo: **https://github.com/DOUGLASOFNIGERIA/logsentry**

The three demo images are ready in `screenshots/week1/`:

- `screenshots/week1/01-code.png`
- `screenshots/week1/02-parsing.png`
- `screenshots/week1/03-summary.png`

## 1. GitHub (done)

The project is already published. To push future changes:

```bash
git add .
git commit -m "Describe the change"
git push
```

## 2. Post on LinkedIn

1. Open https://www.linkedin.com/feed/ and start a post.
2. Copy the caption from `linkedin_caption.txt`.
3. Upload the three PNGs from `screenshots/week1/`.
4. Tag `@SkillMe`.
5. Click **Post**.

Tip: `linkedin_share_url.txt` contains a composer URL with the caption
already filled in. Open it from PowerShell with:

```powershell
Start-Process (Get-Content .\linkedin_share_url.txt)
```

If LinkedIn ignores the prefilled text, paste the caption manually.

Suggested caption:

> 🚀 Week 1 of my remote cybersecurity internship at @SkillMe is done! Here's my milestone for 'LogSentry: Brute-force Login Detector'.
>
> What I did in Week 1:
> * Built a Python parser that extracts fields from authentication logs
> * Used regular expressions to turn raw log lines into structured data
> * Learned how defenders use logs to spot problems
>
> Here's a quick demo of it running 👇
>
> GitHub: https://github.com/DOUGLASOFNIGERIA/logsentry
>
> We're hiring tech interns. Apply for the remote cybersecurity internship at SkillMe: https://www.skill-me-intern.in/internships/cybersecurity?utm_source=linkedin&utm_medium=student_post&utm_campaign=week1&utm_content=cyber
>
> #SkillMe #CybersecurityInternship #Internship #CyberSecurity #BuildInPublic #LearningByDoing #TechInternship

## 3. Submit the post link

On your published LinkedIn post, click `...` → **Copy link to post**, then
paste that URL into the internship dashboard and submit it for review.
