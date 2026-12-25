# Walkthrough

This section follows the upload and browser-side behavior observed during testing. The screenshots should be added in the same order so readers can follow the finding without relying on raw request dumps.

## 1. Upload validation

The first part of the test showed that the upload checks did not consistently reject content that could later be interpreted as HTML.

![Upload validation evidence](../evidence/01-upload-validation.png)

*Add a sanitized screenshot showing the upload result. Hide session cookies, authorization headers, CSRF tokens, private addresses, and unrelated application data.*

## 2. Stored content served by the application

After the upload, the application made the stored resource available through its upload path. The important observation was that the browser treated the response as active content rather than as a passive file download.

![Stored file response](../evidence/02-stored-file-response.png)

*Add a screenshot of the relevant response and headers. Redact hostnames, unique upload paths, tokens, and any identifying information.*

## 3. Browser-side execution

When the stored resource was opened in the browser, the proof-of-concept produced a visible JavaScript alert. This confirmed that script from the uploaded content was being executed in the application's origin.

![Browser-side execution evidence](../evidence/03-xss-confirmation.png)

*Add the browser screenshot showing the harmless confirmation alert. Do not include session data or a live target address.*

## 4. Security impact

The issue is more serious when a privileged user can be made to view the uploaded resource. In that situation, the script runs in the viewer's application context. The broader research notes describe how this behavior could be combined with weaknesses in a privileged archive-extraction workflow.

The impact depends on the roles involved, the application's configuration, and the permissions of the process handling extracted files. See [Technical analysis](technical-analysis.md) for the full chain and [Assessment notes](assessment-notes.md) for the stated prerequisites and severity context.

## Evidence handling

Before committing screenshots:

- Remove cookies, authorization headers, CSRF tokens, passwords, and API keys.
- Replace local hostnames, private IP addresses, and unique resource paths with neutral labels.
- Remove customer information and unrelated browser tabs.
- Use screenshots from a test environment you own or are authorized to assess.
- Keep the original evidence private if it contains sensitive environment details.
