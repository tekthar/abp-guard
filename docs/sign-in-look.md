# The sign-in page's look

Since 0.16.0. A site's admins choose how the sign-in page looks; anyone, signed in or not, reads it, since the page
shows it before anyone signs in.

## What an admin sets

- **Layout:** `split` (the form beside an image), `card` (the form on a card over the image) or `plain` (the form
  alone, centred). A site whose admins haven't saved a look gets `plain`.
- **The image's side** (`start` or `end`) and its **focus**: the point kept in view as the image is cropped, 0 to 100
  across and down.
- **An image and a logo**, uploaded first, then named by the look. A null image is the host's own photo, if it gives one.
- **A headline** (at most 80 characters) and **a line under it** (at most 240), each by language code.
- **A brand colour** for the button and the logo tile, and **a background** for the centred layout, each `#rrggbb`.

The look is checked and tidied as it's saved: a known layout and side, the focus inside the picture, texts trimmed with
empty ones dropped, and pictures named as a URL may carry them. A stored look Guard can't read shows the default until
it's saved again.

## The API

| Route | Who | What |
| --- | --- | --- |
| `GET api/guard/sign-in/look` | anyone | the look, with each picture's open address |
| `PUT api/guard/sign-in/look` | site admins | saves it; the pictures it names must still be kept |
| `POST api/guard/sign-in/images?logo=` | site admins | keeps a photo (at most 3 MB) or a logo (at most 1 MB), giving its file name |
| `GET api/guard/sign-in/images/{file}` | anyone | the host's own photo, or a picture the look names; nothing else |

A picture is sent with `X-Content-Type-Options: nosniff` and a CSP that runs nothing. One the look names is cached for
a year; the host's own photo for a day, since an upgrade may change it.

## For the host

Two seams, each with a default:

- **`ISignInLookStore`** keeps the look as JSON. The default, `GuardSignInLookStore`, keeps it in `guard.sign_in_look`,
  one row for the site. A host that already keeps a look in its own table gives its own store and leaves Guard's empty.
- **`ISignInPictures`** keeps the pictures. The default keeps none, so a look is words and colours until the host gives
  one, over its picture store or AbpCluster.Storage. It names the host's own photo (`DefaultImage`) and, if it wants,
  where an admin previews an upload before the look names it (`PreviewUrl`, the host's own address behind sign-in). The
  file names it gives must be ones a URL carries as they are: letters, digits, dot, dash and underscore.
